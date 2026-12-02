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

// Entry repräsentiert einen unveränderlichen, SHA-256-verketteten Audit-Eintrag.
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
	MAC          string          `json:"mac,omitempty"` // HMAC-SHA256 über entry_hash mit geheimem Schlüssel: verhindert Neuberechnung der Kette durch Angreifer mit reinem DB-Zugriff
}

// Logger verwaltet die manipulationssichere Audit-Hashkette und optionales CEF/Syslog-Forwarding.
type Logger struct {
	mu           sync.Mutex
	entries      []Entry
	lastHash     string
	syslogAddr   string
	syslogFormat string
	macKey       []byte
}

// NewLogger initialisiert die Audit-Engine.
func NewLogger(syslogAddr, syslogFormat string) *Logger {
	return &Logger{
		lastHash:     GenesisHash,
		syslogAddr:   syslogAddr,
		syslogFormat: strings.ToLower(syslogFormat),
	}
}

// ComputeEntryHash berechnet deterministisch den SHA-256-Hash eines Audit-Eintrags über den Vorgänger-Hash.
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

// Record hängt ein neues Ereignis revisionssicher an die Hashkette an.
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

// VerifyChain überprüft die gesamte Audit-Historie auf nachträgliche Löschung, Einfügung oder Änderung.
func VerifyChain(entries []Entry) (bool, int64, error) {
	expectedPrev := GenesisHash
	for i, e := range entries {
		if e.Seq != int64(i+1) {
			return false, e.Seq, fmt.Errorf("sequenzlücke bei Index %d (gefunden Seq=%d)", i+1, e.Seq)
		}
		if e.PrevHash != expectedPrev {
			return false, e.Seq, errors.New("verkettungsbruch: prev_hash stimmt nicht mit Vorgänger überein")
		}
		computed := ComputeEntryHash(e)
		if e.EntryHash != computed {
			return false, e.Seq, errors.New("manipulationsverdacht: entry_hash weicht vom Inhalt ab")
		}
		expectedPrev = e.EntryHash
	}
	return true, int64(len(entries)), nil
}

// List gibt Audit-Einträge mandantengefiltert (oder komplett für GlobalSuperAdmin) zurück.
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

// All gibt eine Kopie der vollständigen Kette zur Integritätsprüfung zurück.
func (l *Logger) All() []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	cp := make([]Entry, len(l.entries))
	copy(cp, l.entries)
	return cp
}

// Restore lädt persistierte Einträge beim Start und verifiziert sofort deren Hashkette.
func (l *Logger) Restore(entries []Entry) error {
	ok, seq, err := VerifyChain(entries)
	if !ok {
		return fmt.Errorf("audit-Kette bei Sequenz %d beschädigt: %w", seq, err)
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

// FormatCEF erzeugt eine SIEM-/FortiAnalyzer-kompatible Common Event Format (CEF) Zeile.
func FormatCEF(e Entry) string {
	clean := func(s string) string {
		s = strings.ReplaceAll(s, "|", "\\|")
		s = strings.ReplaceAll(s, "=", "\\=")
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

// SetMACKey aktiviert die Authentifizierung neuer Einträge per HMAC (Schlüssel z. B. aus dem Master-Key abgeleitet).
func (l *Logger) SetMACKey(key []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.macKey = append([]byte(nil), key...)
}

// MACKey liefert eine Kopie des Schlüssels für VerifyChainKeyed (nil, falls nicht gesetzt).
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

func computeMAC(key []byte, entryHash string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(entryHash))
	return hex.EncodeToString(m.Sum(nil))
}

// VerifyChainKeyed prüft zusätzlich die MACs. Einträge aus der Zeit vor Einführung der MACs (nur am Anfang der Kette)
// bleiben gültig; sobald ein Eintrag einen MAC trägt, müssen alle folgenden einen gültigen tragen.
func VerifyChainKeyed(entries []Entry, key []byte) (bool, int64, error) {
	if ok, seq, err := VerifyChain(entries); !ok {
		return ok, seq, err
	}
	if len(key) == 0 {
		return true, int64(len(entries)), nil
	}
	seenMAC := false
	for _, e := range entries {
		if e.MAC == "" {
			if seenMAC {
				return false, e.Seq, errors.New("manipulationsverdacht: MAC fehlt nach MAC-geschützten Einträgen")
			}
			continue
		}
		seenMAC = true
		if !hmac.Equal([]byte(e.MAC), []byte(computeMAC(key, e.EntryHash))) {
			return false, e.Seq, errors.New("manipulationsverdacht: MAC ungültig (Kette ohne Schlüssel neu berechnet?)")
		}
	}
	return true, int64(len(entries)), nil
}
