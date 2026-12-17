package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/i18n"
)

var validSlugRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// Repository provides tenant-isolated access to all domain objects with persistent
// storage via a StateBackend (and an optional file fallback for isolated unit tests).
type Repository struct {
	mu                   sync.RWMutex
	vault                *crypto.EnvelopeVault
	dataPath             string
	backend              StateBackend
	backendType          string
	auditLog             *audit.Logger
	auditCorruptErr      string
	auditSynced          int64 // highest audit sequence number stored in the backend
	auditRewrite         bool  // next save replaces all stored audit entries (MAC rekey, restore)
	lastHeartbeatPersist map[string]time.Time
	serialIndex          map[string]string // caID + "|" + serialHex -> certID for O(1) OCSP lookup
	events               CertEventStore    // certificate timelines, outside the state document
	state                persistedState
}

type persistedState struct {
	Tenants            map[string]*Tenant               `json:"tenants"`
	Users              map[string]*User                 `json:"users"`
	CAs                map[string]*CertificateAuthority `json:"cas"`
	DNSProviders       map[string]*DNSProvider          `json:"dns_providers"`
	ACMEAccounts       map[string]*ACMEAccount          `json:"acme_accounts"`
	ACMEServerAccounts map[string]*ACMEServerAccount    `json:"acme_server_accounts"`
	Certificates       map[string]*Certificate          `json:"certificates"`
	EABTokens          map[string]*EABToken             `json:"eab_tokens"`
	ESTProfiles        map[string]*ESTProfile           `json:"est_profiles,omitempty"`
	Publishers         map[string]*CRLPublisher         `json:"publishers"`
	Agents             map[string]*Agent                `json:"agents"`
	Targets            map[string]*Target               `json:"targets"`
	AgentJobs          map[string]*AgentJob             `json:"agent_jobs"`
	Endpoints          map[string]*MonitoredEndpoint    `json:"endpoints"`
	Incidents          map[string]*Incident             `json:"incidents"`
	AlertConfigs       map[string]*AlertChannelConfig   `json:"alert_configs"`
	SSOConfig          *SSOProviderConfig               `json:"sso_config,omitempty"`
	WinCAEnabled       bool                             `json:"win_ca_enabled"`
	ADEnrollCfg        *ADEnrollmentConfig              `json:"ad_enroll_cfg,omitempty"`
	SystemSettings     *SystemRuntimeSettings           `json:"system_settings,omitempty"`
	Modules            map[string]*Module               `json:"modules,omitempty"`
	TrustedModuleKeys  map[string]*TrustedModuleKey     `json:"trusted_module_keys,omitempty"`
	ModuleCatalogURL   string                           `json:"module_catalog_url,omitempty"`
	AuditCheckpoint    *audit.Checkpoint                `json:"audit_checkpoint,omitempty"` // last archived audit entry
}

func newEmptyState() persistedState {
	return persistedState{
		Tenants:            make(map[string]*Tenant),
		Users:              make(map[string]*User),
		CAs:                make(map[string]*CertificateAuthority),
		DNSProviders:       make(map[string]*DNSProvider),
		ACMEAccounts:       make(map[string]*ACMEAccount),
		ACMEServerAccounts: make(map[string]*ACMEServerAccount),
		Certificates:       make(map[string]*Certificate),
		EABTokens:          make(map[string]*EABToken),
		ESTProfiles:        make(map[string]*ESTProfile),
		Publishers:         make(map[string]*CRLPublisher),
		Agents:             make(map[string]*Agent),
		Targets:            make(map[string]*Target),
		AgentJobs:          make(map[string]*AgentJob),
		Endpoints:          make(map[string]*MonitoredEndpoint),
		Incidents:          make(map[string]*Incident),
		AlertConfigs:       make(map[string]*AlertChannelConfig),
		Modules:            make(map[string]*Module),
		TrustedModuleKeys:  make(map[string]*TrustedModuleKey),
	}
}

func (s *persistedState) ensureMaps() {
	if s.Tenants == nil {
		s.Tenants = make(map[string]*Tenant)
	}
	if s.Users == nil {
		s.Users = make(map[string]*User)
	}
	if s.CAs == nil {
		s.CAs = make(map[string]*CertificateAuthority)
	}
	if s.DNSProviders == nil {
		s.DNSProviders = make(map[string]*DNSProvider)
	}
	if s.ACMEAccounts == nil {
		s.ACMEAccounts = make(map[string]*ACMEAccount)
	}
	if s.ACMEServerAccounts == nil {
		s.ACMEServerAccounts = make(map[string]*ACMEServerAccount)
	}
	if s.Certificates == nil {
		s.Certificates = make(map[string]*Certificate)
	}
	if s.EABTokens == nil {
		s.EABTokens = make(map[string]*EABToken)
	}
	if s.ESTProfiles == nil {
		s.ESTProfiles = make(map[string]*ESTProfile)
	}
	if s.Publishers == nil {
		s.Publishers = make(map[string]*CRLPublisher)
	}
	if s.Agents == nil {
		s.Agents = make(map[string]*Agent)
	}
	if s.Targets == nil {
		s.Targets = make(map[string]*Target)
	}
	if s.AgentJobs == nil {
		s.AgentJobs = make(map[string]*AgentJob)
	}
	if s.Endpoints == nil {
		s.Endpoints = make(map[string]*MonitoredEndpoint)
	}
	if s.Incidents == nil {
		s.Incidents = make(map[string]*Incident)
	}
	if s.AlertConfigs == nil {
		s.AlertConfigs = make(map[string]*AlertChannelConfig)
	}
	if s.Modules == nil {
		s.Modules = make(map[string]*Module)
	}
	if s.TrustedModuleKeys == nil {
		s.TrustedModuleKeys = make(map[string]*TrustedModuleKey)
	}
	// Migration: state written before DeployedCertID existed. A target whose last deployment succeeded counts as up to
	// date, so the scheduler does not redeploy every target once after the update.
	for _, tg := range s.Targets {
		if tg.DeployedCertID == "" && strings.HasPrefix(tg.LastDeployStatus, "ok") {
			tg.DeployedCertID = tg.AssignedCertID
		}
	}
}

func NewRepository(vault *crypto.EnvelopeVault, dataDir string) (*Repository, error) {
	r := &Repository{
		vault:       vault,
		serialIndex: make(map[string]string),
		events:      &memCertEvents{},
		state:       newEmptyState(),
	}
	if dataDir != "" {
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			return nil, err
		}
		r.dataPath = filepath.Join(dataDir, "autocert_state.json")
		if err := r.loadFromDisk(); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func (r *Repository) rebuildSerialIndexLocked() {
	r.serialIndex = make(map[string]string, len(r.state.Certificates))
	for _, c := range r.state.Certificates {
		if c.IssuingCAID != "" && c.SerialNumber != "" {
			r.serialIndex[c.IssuingCAID+"|"+c.SerialNumber] = c.ID
		}
	}
}

// AttachBackend enables persistent storage (kind e.g. "sqlite") and loads existing data + audit chain.
func (r *Repository) AttachBackend(ctx context.Context, b StateBackend, kind string, auditLog *audit.Logger) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.backend = b
	r.backendType = kind
	r.auditLog = auditLog
	if ev, ok := b.(CertEventStore); ok {
		r.events = ev
	}

	rawState, rawAudit, encEnabled, found, err := b.LoadState(ctx)
	if err != nil {
		return err
	}
	if found && len(rawState) > 0 {
		loaded := newEmptyState()
		if err := json.Unmarshal(rawState, &loaded); err != nil {
			return fmt.Errorf("error decoding the %s state: %w", kind, err)
		}
		loaded.ensureMaps()
		r.state = loaded
		r.rebuildSerialIndexLocked()
		if encEnabled != nil {
			r.vault.SetEncryptionEnabled(*encEnabled)
		}
		if auditLog != nil && (len(rawAudit) > 0 || loaded.AuditCheckpoint != nil) {
			var entries []audit.Entry
			if json.Unmarshal(rawAudit, &entries) == nil && (len(entries) > 0 || loaded.AuditCheckpoint != nil) {
				if rErr := auditLog.Restore(loaded.AuditCheckpoint, entries); rErr != nil {
					// The stored entries stay untouched as evidence: persistLocked writes no audit while this is set.
					log.Printf("ERROR: persisted audit chain failed verification (raw entries preserved): %v", rErr)
					r.auditCorruptErr = rErr.Error()
				} else {
					r.auditSynced = entries[len(entries)-1].Seq
				}
			}
		}
	}
	return nil
}

// AuditIntegrityError returns a non-empty error string if startup audit restoration detected tampering.
func (r *Repository) AuditIntegrityError() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.auditCorruptErr
}

func (r *Repository) StorageBackend() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.backendType != "" {
		return r.backendType
	}
	if r.dataPath != "" {
		return "json_file"
	}
	return "memory"
}

// SyncAudit persists newly added audit entries in the backend.
func (r *Repository) SyncAudit() {
	r.mu.Lock()
	defer r.mu.Unlock()
	_ = r.persistLocked()
}

// NormalizeSlug cleans up user input (e.g. "Customer North Ltd" -> "customer-north-ltd").
func NormalizeSlug(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	replacer := strings.NewReplacer("ä", "ae", "ö", "oe", "ü", "ue", "ß", "ss", " ", "-", "_", "-")
	s = replacer.Replace(s)
	var b strings.Builder
	lastDash := false
	for _, ch := range s {
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			b.WriteRune(ch)
			lastDash = false
		} else if ch == '-' && !lastDash && b.Len() > 0 {
			b.WriteRune('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func NewUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(b[0:4]),
		hex.EncodeToString(b[4:6]),
		hex.EncodeToString(b[6:8]),
		hex.EncodeToString(b[8:10]),
		hex.EncodeToString(b[10:16]),
	)
}

func matchesTenantFilter(scope AccessScope, itemTenantID string) bool {
	if scope.TenantID != "" {
		return itemTenantID == scope.TenantID
	}
	return scope.IsSuperAdmin
}

// ExportSnapshot serializes the entire state for encrypted backups.
func (r *Repository) ExportSnapshot() ([]byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return json.MarshalIndent(r.state, "", "  ")
}

// RestoreSnapshot replaces the state with a backup snapshot and saves it (including the logger's audit chain).
// Only intended for offline restore into an empty data directory.
func (r *Repository) RestoreSnapshot(raw []byte) error {
	loaded := newEmptyState()
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return fmt.Errorf("snapshot not readable: %w", err)
	}
	loaded.ensureMaps()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state = loaded
	r.rebuildSerialIndexLocked()
	r.auditRewrite = true // the logger holds the restored chain
	return r.persistLocked()
}

func (r *Repository) persistLocked() error {
	if r.backend != nil {
		return r.saveToBackendLocked()
	}
	if r.dataPath == "" {
		return nil
	}
	raw, err := json.MarshalIndent(r.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := r.dataPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.dataPath)
}

func (r *Repository) loadFromDisk() error {
	raw, err := os.ReadFile(r.dataPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if err := json.Unmarshal(raw, &r.state); err != nil {
		return err
	}
	r.state.ensureMaps()
	r.rebuildSerialIndexLocked()
	return nil
}

// saveToBackendLocked writes the state and only the audit entries added since the last save.
func (r *Repository) saveToBackendLocked() error {
	var newAudit []audit.Entry
	replace := false
	if r.auditCorruptErr == "" && r.auditLog != nil {
		r.state.AuditCheckpoint = r.auditLog.Checkpoint()
		var ok bool
		if !r.auditRewrite {
			newAudit, ok = r.auditLog.Since(r.auditSynced)
		}
		if replace = r.auditRewrite || !ok; replace {
			newAudit = r.auditLog.All()
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := r.backend.SaveState(ctx, r.vault.IsEncryptionEnabled(), &r.state, newAudit, replace); err != nil {
		return err
	}
	r.auditRewrite = false
	if n := len(newAudit); n > 0 {
		r.auditSynced = newAudit[n-1].Seq
	} else if replace {
		r.auditSynced = 0
	}
	return nil
}

// ArchiveAudit removes the audit entries up to and including seq and stores the shortened chain together with
// its signed checkpoint in one transaction. It returns the removed entries; callers export them beforehand.
func (r *Repository) ArchiveAudit(seq int64) ([]audit.Entry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.backend == nil || r.auditLog == nil || r.auditCorruptErr != "" {
		return nil, i18n.New("msg.store.audit_archive_unavailable")
	}
	archived, err := r.auditLog.Archive(seq)
	if err != nil {
		return nil, err
	}
	r.auditRewrite = true // drops the archived rows from the audit table
	return archived, r.persistLocked()
}
