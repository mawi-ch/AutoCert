package audit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/version"
)

const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry represents an immutable, SHA-256 chained audit entry.
type Entry struct {
	Seq          int64           `json:"seq"`
	TenantID     string          `json:"tenant_id,omitempty"`
	OccurredAt   time.Time       `json:"occurred_at"`
	Actor        string          `json:"actor"`
	SourceIP     string          `json:"source_ip"`
	Action       string          `json:"action"`
	ResourceType string          `json:"resource_type"`
	ResourceID   string          `json:"resource_id"`
	Payload      json.RawMessage `json:"payload"`
	PrevHash     string          `json:"prev_hash"`
	EntryHash    string          `json:"entry_hash"`
	MAC          string          `json:"mac,omitempty"` // HMAC-SHA256 over entry_hash with a secret key: prevents attackers with plain DB access from recomputing the chain
}

// Logger manages the tamper-evident audit hash chain and optional CEF/syslog forwarding.
type Logger struct {
	mu           sync.Mutex
	entries      []Entry
	lastHash     string
	syslogAddr   string
	syslogFormat string
	macKey       []byte
}

// NewLogger initializes the audit engine.
func NewLogger(syslogAddr, syslogFormat string) *Logger {
	return &Logger{
		lastHash:     GenesisHash,
		syslogAddr:   syslogAddr,
		syslogFormat: strings.ToLower(syslogFormat),
	}
}

// ComputeEntryHash deterministically computes the SHA-256 hash of an audit entry over the previous hash.
func ComputeEntryHash(e Entry) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%s|%s",
		e.PrevHash,
		e.OccurredAt.UTC().Format(time.RFC3339Nano),
		e.TenantID,
		e.Actor,
		e.SourceIP,
		e.Action,
		e.ResourceType,
		e.ResourceID,
		string(e.Payload),
	)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// Record appends a new event to the hash chain in an audit-proof way.
func (l *Logger) Record(tenantID, actor, sourceIP, action, resourceType, resourceID string, details any) Entry {
	l.mu.Lock()
	defer l.mu.Unlock()

	rawPayload := []byte("{}")
	if details != nil {
		if b, err := json.Marshal(details); err == nil {
			rawPayload = b
		}
	}

	entry := Entry{
		Seq:          int64(len(l.entries) + 1),
		TenantID:     tenantID,
		OccurredAt:   time.Now().UTC(),
		Actor:        actor,
		SourceIP:     sourceIP,
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Payload:      rawPayload,
		PrevHash:     l.lastHash,
	}
	entry.EntryHash = ComputeEntryHash(entry)
	entry.MAC = l.macFor(entry.EntryHash)
	l.lastHash = entry.EntryHash
	l.entries = append(l.entries, entry)

	if l.syslogAddr != "" {
		go l.forwardSyslog(entry)
	}
	return entry
}

// VerifyChain checks the entire audit history for later deletion, insertion or modification.
func VerifyChain(entries []Entry) (bool, int64, error) {
	expectedPrev := GenesisHash
	for i, e := range entries {
		if e.Seq != int64(i+1) {
			return false, e.Seq, fmt.Errorf("sequence gap at index %d (found seq=%d)", i+1, e.Seq)
		}
		if e.PrevHash != expectedPrev {
			return false, e.Seq, errors.New("chain break: prev_hash does not match the predecessor")
		}
		computed := ComputeEntryHash(e)
		if e.EntryHash != computed {
			return false, e.Seq, errors.New("tampering suspected: entry_hash does not match the content")
		}
		expectedPrev = e.EntryHash
	}
	return true, int64(len(entries)), nil
}

// List returns audit entries filtered by tenant (or all for GlobalSuperAdmin).
func (l *Logger) List(tenantID string, isSuperAdmin bool, limit int) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()

	out := make([]Entry, 0)
	for i := len(l.entries) - 1; i >= 0; i-- {
		e := l.entries[i]
		if isSuperAdmin || e.TenantID == tenantID {
			out = append(out, e)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out
}

// All returns a copy of the complete chain for integrity checks.
func (l *Logger) All() []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	cp := make([]Entry, len(l.entries))
	copy(cp, l.entries)
	return cp
}

// Since returns a copy of the entries after sequence number seq. ok is false if seq does not match
// this chain (e.g. after a reset), in which case the caller must persist the whole chain again.
func (l *Logger) Since(seq int64) (newer []Entry, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if seq < 0 || seq > int64(len(l.entries)) || (seq > 0 && l.entries[seq-1].Seq != seq) {
		return nil, false
	}
	return append([]Entry(nil), l.entries[seq:]...), true
}

// Restore loads persisted entries at startup and verifies their hash chain (and MACs if a MAC key is configured).
func (l *Logger) Restore(entries []Entry) error {
	l.mu.Lock()
	macKey := append([]byte(nil), l.macKey...)
	l.mu.Unlock()
	ok, seq, err := VerifyChainKeyed(entries, macKey)
	if !ok {
		return fmt.Errorf("audit chain damaged at sequence %d: %w", seq, err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = make([]Entry, len(entries))
	copy(l.entries, entries)
	if len(entries) > 0 {
		l.lastHash = entries[len(entries)-1].EntryHash
	} else {
		l.lastHash = GenesisHash
	}
	return nil
}

// FormatCEF creates a SIEM/FortiAnalyzer compatible Common Event Format (CEF) line.
func FormatCEF(e Entry) string {
	clean := func(s string) string {
		s = strings.NewReplacer("\r", " ", "\n", " ", `\`, `\\`, "|", `\|`, "=", `\=`).Replace(s)
		return s
	}
	return fmt.Sprintf("CEF:0|AutoCert|PKIPlatform|%s|%s|%s|5|rt=%s src=%s suser=%s cs1Label=TenantID cs1=%s cs2Label=ResourceID cs2=%s cs3Label=Hash cs3=%s",
		version.Version,
		clean(e.Action),
		clean(e.ResourceType+":"+e.Action),
		e.OccurredAt.Format(time.RFC3339),
		clean(e.SourceIP),
		clean(e.Actor),
		clean(e.TenantID),
		clean(e.ResourceID),
		e.EntryHash,
	)
}

func (l *Logger) forwardSyslog(e Entry) {
	conn, err := net.DialTimeout("udp", l.syslogAddr, 2*time.Second)
	if err != nil {
		return
	}
	defer conn.Close()

	var msg string
	if l.syslogFormat == "cef" {
		msg = fmt.Sprintf("<134>1 %s autocert - - - %s\n", e.OccurredAt.Format(time.RFC3339), FormatCEF(e))
	} else {
		b, _ := json.Marshal(e)
		msg = fmt.Sprintf("<134>1 %s autocert - - - %s\n", e.OccurredAt.Format(time.RFC3339), string(b))
	}
	_, _ = conn.Write([]byte(msg))
}

// SetMACKey enables HMAC authentication of new entries (key e.g. derived from the master key).
func (l *Logger) SetMACKey(key []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.macKey = append([]byte(nil), key...)
}

// MACKey returns a copy of the key for VerifyChainKeyed (nil if not set).
func (l *Logger) MACKey() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.macKey...)
}

func (l *Logger) macFor(entryHash string) string {
	if len(l.macKey) == 0 {
		return ""
	}
	return computeMAC(l.macKey, entryHash)
}

// DeriveAuditMACKey derives the domain-separated HMAC key for audit chain entries from the master KEK.
func DeriveAuditMACKey(masterKEK []byte) []byte {
	m := hmac.New(sha256.New, masterKEK)
	m.Write([]byte("autocert-audit-chain-mac:v1"))
	return m.Sum(nil)
}

func computeMAC(key []byte, entryHash string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(entryHash))
	return hex.EncodeToString(m.Sum(nil))
}

// VerifyChainKeyed also checks the MACs. Entries from before MACs were introduced (only at the start of the chain)
// stay valid; as soon as one entry carries a MAC, all following ones must carry a valid one, and when a MAC key
// is supplied a non-empty chain cannot consist solely of MAC-stripped entries.
func VerifyChainKeyed(entries []Entry, key []byte) (bool, int64, error) {
	if ok, seq, err := VerifyChain(entries); !ok {
		return ok, seq, err
	}
	if len(key) == 0 || len(entries) == 0 {
		return true, int64(len(entries)), nil
	}
	seenMAC := false
	for _, e := range entries {
		if e.MAC == "" {
			if seenMAC {
				return false, e.Seq, errors.New("tampering suspected: MAC missing after MAC-protected entries")
			}
			continue
		}
		seenMAC = true
		if !hmac.Equal([]byte(e.MAC), []byte(computeMAC(key, e.EntryHash))) {
			return false, e.Seq, errors.New("tampering suspected: invalid MAC (chain recomputed without the key?)")
		}
	}
	if !seenMAC {
		return false, entries[len(entries)-1].Seq, errors.New("tampering suspected: audit chain has no MAC-protected entries")
	}
	return true, int64(len(entries)), nil
}

// RekeyMAC verifies the existing chain with oldKey (if entries exist) and re-signs every entry's
// MAC field under newKey (used during master KEK rotation).
func (l *Logger) RekeyMAC(oldKey, newKey []byte) error {
	if len(newKey) == 0 {
		return errors.New("new audit MAC key must not be empty")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) > 0 {
		if ok, _, err := VerifyChainKeyed(l.entries, oldKey); !ok {
			return err
		}
		for i := range l.entries {
			l.entries[i].MAC = computeMAC(newKey, l.entries[i].EntryHash)
		}
	}
	l.macKey = append([]byte(nil), newKey...)
	return nil
}
