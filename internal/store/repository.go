package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/crypto"
)

var validSlugRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// Repository bietet mandantenisolierten Zugriff auf alle Domänenobjekte mit produktiver
// PostgreSQL-17-Persistenz (sowie optionalem Datei-Fallback für isolierte Unit-Tests).
type Repository struct {
	mu          sync.RWMutex
	vault       *crypto.EnvelopeVault
	dataPath    string
	backend     StateBackend
	backendType string
	auditLog    *audit.Logger
	state       persistedState
}

type persistedState struct {
	Tenants        map[string]*Tenant               `json:"tenants"`
	Users          map[string]*User                 `json:"users"`
	CAs            map[string]*CertificateAuthority `json:"cas"`
	DNSProviders   map[string]*DNSProvider          `json:"dns_providers"`
	ACMEAccounts   map[string]*ACMEAccount          `json:"acme_accounts"`
	Certificates   map[string]*Certificate          `json:"certificates"`
	EABTokens      map[string]*EABToken             `json:"eab_tokens"`
	Publishers     map[string]*CRLPublisher         `json:"publishers"`
	Agents         map[string]*Agent                `json:"agents"`
	Targets        map[string]*Target               `json:"targets"`
	AgentJobs      map[string]*AgentJob             `json:"agent_jobs"`
	Endpoints      map[string]*MonitoredEndpoint    `json:"endpoints"`
	Incidents      map[string]*Incident             `json:"incidents"`
	AlertConfigs   map[string]*AlertChannelConfig   `json:"alert_configs"`
	SSOConfig      *SSOProviderConfig               `json:"sso_config,omitempty"`
	WinCAEnabled   bool                             `json:"win_ca_enabled"`
	ADEnrollCfg    *ADEnrollmentConfig              `json:"ad_enroll_cfg,omitempty"`
	SystemSettings *SystemRuntimeSettings           `json:"system_settings,omitempty"`
}

func newEmptyState() persistedState {
	return persistedState{
		Tenants:      make(map[string]*Tenant),
		Users:        make(map[string]*User),
		CAs:          make(map[string]*CertificateAuthority),
		DNSProviders: make(map[string]*DNSProvider),
		ACMEAccounts: make(map[string]*ACMEAccount),
		Certificates: make(map[string]*Certificate),
		EABTokens:    make(map[string]*EABToken),
		Publishers:   make(map[string]*CRLPublisher),
		Agents:       make(map[string]*Agent),
		Targets:      make(map[string]*Target),
		AgentJobs:    make(map[string]*AgentJob),
		Endpoints:    make(map[string]*MonitoredEndpoint),
		Incidents:    make(map[string]*Incident),
		AlertConfigs: make(map[string]*AlertChannelConfig),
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
	if s.Certificates == nil {
		s.Certificates = make(map[string]*Certificate)
	}
	if s.EABTokens == nil {
		s.EABTokens = make(map[string]*EABToken)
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
}

func NewRepository(vault *crypto.EnvelopeVault, dataDir string) (*Repository, error) {
	r := &Repository{
		vault: vault,
		state: newEmptyState(),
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

// AttachPostgres aktiviert die dauerhafte PostgreSQL-17-Speicherung und lädt vorhandene Daten + Audit-Kette.
func (r *Repository) AttachPostgres(ctx context.Context, pg *PostgresBackend, auditLog *audit.Logger) error {
	return r.attachBackend(ctx, pg, "postgres", auditLog)
}

// AttachSQLite aktiviert die eingebettete Pure-Go-SQLite-Speicherung (ideal für nativen Windows-/Linux-Betrieb).
func (r *Repository) AttachSQLite(ctx context.Context, sq *SQLiteBackend, auditLog *audit.Logger) error {
	return r.attachBackend(ctx, sq, "sqlite", auditLog)
}

func (r *Repository) attachBackend(ctx context.Context, b StateBackend, kind string, auditLog *audit.Logger) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.backend = b
	r.backendType = kind
	r.auditLog = auditLog

	rawState, rawAudit, encEnabled, found, err := b.LoadState(ctx)
	if err != nil {
		return err
	}
	if found && len(rawState) > 0 {
		loaded := newEmptyState()
		if err := json.Unmarshal(rawState, &loaded); err != nil {
			return fmt.Errorf("fehler beim Dekodieren des %s-Zustands: %w", kind, err)
		}
		loaded.ensureMaps()
		r.state = loaded
		if encEnabled != nil {
			r.vault.SetEncryptionEnabled(*encEnabled)
		}
		if auditLog != nil && len(rawAudit) > 0 {
			var entries []audit.Entry
			if json.Unmarshal(rawAudit, &entries) == nil && len(entries) > 0 {
				_ = auditLog.Restore(entries)
			}
		}
	}
	return nil
}

func (r *Repository) HasPostgres() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.backendType == "postgres"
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

// SyncAudit speichert neu hinzugekommene Audit-Einträge dauerhaft in PostgreSQL.
func (r *Repository) SyncAudit() {
	r.mu.Lock()
	defer r.mu.Unlock()
	_ = r.persistLocked()
}

// NormalizeSlug bereinigt Benutzereingaben (z. B. "Kunde Nord AG" -> "kunde-nord-ag").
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

// SetDatabaseEncryptionMode schaltet die PostgreSQL-Feldverschlüsselung live ein (AES-256-GCM, v=1)
// oder aus (Klartext, v=0) und migriert sämtliche vorhandenen Geheimnisse verlustfrei!
func (r *Repository) SetDatabaseEncryptionMode(scope AccessScope, enableEncryption bool) (int, error) {
	if !scope.IsSuperAdmin {
		return 0, ErrTenantAccessDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.vault.IsEncryptionEnabled() == enableEncryption {
		return 0, r.persistLocked()
	}

	// 1. Aktuelle Klartext-DEKs aller Mandanten vor dem Umschalten auslesen
	oldDEKs := make(map[string]*crypto.SealedBlob, len(r.state.Tenants))
	rawDEKs := make(map[string][]byte, len(r.state.Tenants))
	for id, t := range r.state.Tenants {
		oldDEKs[id] = t.WrappedDEK
		raw, err := r.vault.UnwrapTenantDEK(id, t.WrappedDEK)
		if err != nil {
			return 0, fmt.Errorf("mandant %s DEK konnte vor Migration nicht gelesen werden: %w", t.Slug, err)
		}
		rawDEKs[id] = raw
	}
	defer func() {
		for _, b := range rawDEKs {
			crypto.ZeroBytes(b)
		}
	}()

	// 2. Zielmodus im Vault aktivieren und alle Mandanten-DEKs neu einpacken (v=1 oder v=0)
	r.vault.SetEncryptionEnabled(enableEncryption)
	newDEKs := make(map[string]*crypto.SealedBlob, len(r.state.Tenants))
	migrated := 0

	for id, t := range r.state.Tenants {
		wrapped, err := r.vault.WrapTenantDEK(id, rawDEKs[id])
		if err != nil {
			return 0, err
		}
		t.WrappedDEK = wrapped
		newDEKs[id] = wrapped
		migrated++
	}

	// 3. Alle mandantenbezogenen Geheimnisse verlustfrei umhüllen
	for _, ca := range r.state.CAs {
		if ca.PrivateKeySealed != nil {
			objType := "subca_key"
			if ca.CAType == "root" {
				objType = "root_ca_key"
			}
			b, err := r.vault.RewrapTenantSecret(ca.TenantID, oldDEKs[ca.TenantID], newDEKs[ca.TenantID], objType, ca.ID, ca.PrivateKeySealed)
			if err != nil {
				return 0, err
			}
			ca.PrivateKeySealed = b
			migrated++
		}
	}
	for _, cert := range r.state.Certificates {
		if cert.PrivateKeySealed != nil {
			b, err := r.vault.RewrapTenantSecret(cert.TenantID, oldDEKs[cert.TenantID], newDEKs[cert.TenantID], "cert_key", cert.ID, cert.PrivateKeySealed)
			if err != nil {
				return 0, err
			}
			cert.PrivateKeySealed = b
			migrated++
		}
	}
	for _, dp := range r.state.DNSProviders {
		if dp.CredentialsSealed != nil {
			b, err := r.vault.RewrapTenantSecret(dp.TenantID, oldDEKs[dp.TenantID], newDEKs[dp.TenantID], "dns_creds", dp.ID, dp.CredentialsSealed)
			if err != nil {
				return 0, err
			}
			dp.CredentialsSealed = b
			migrated++
		}
	}
	for _, acc := range r.state.ACMEAccounts {
		if acc.AccountKeySealed != nil {
			b, err := r.vault.RewrapTenantSecret(acc.TenantID, oldDEKs[acc.TenantID], newDEKs[acc.TenantID], "acme_acc_key", acc.ID, acc.AccountKeySealed)
			if err != nil {
				return 0, err
			}
			acc.AccountKeySealed = b
			migrated++
		}
		if acc.EABHMACSealed != nil {
			b, err := r.vault.RewrapTenantSecret(acc.TenantID, oldDEKs[acc.TenantID], newDEKs[acc.TenantID], "acme_eab_hmac", acc.ID, acc.EABHMACSealed)
			if err != nil {
				return 0, err
			}
			acc.EABHMACSealed = b
			migrated++
		}
	}
	for _, tok := range r.state.EABTokens {
		if tok.HMACSecretSealed != nil {
			b, err := r.vault.RewrapTenantSecret(tok.TenantID, oldDEKs[tok.TenantID], newDEKs[tok.TenantID], "acme_eab", tok.ID, tok.HMACSecretSealed)
			if err != nil {
				return 0, err
			}
			tok.HMACSecretSealed = b
			migrated++
		}
	}
	for _, tg := range r.state.Targets {
		if tg.CredentialsSealed != nil {
			b, err := r.vault.RewrapTenantSecret(tg.TenantID, oldDEKs[tg.TenantID], newDEKs[tg.TenantID], "target_cred", tg.ID, tg.CredentialsSealed)
			if err != nil {
				return 0, err
			}
			tg.CredentialsSealed = b
			migrated++
		}
	}
	for _, pub := range r.state.Publishers {
		if pub.CredentialsSealed != nil {
			b, err := r.vault.RewrapTenantSecret(pub.TenantID, oldDEKs[pub.TenantID], newDEKs[pub.TenantID], "pub_cred", pub.ID, pub.CredentialsSealed)
			if err != nil {
				return 0, err
			}
			pub.CredentialsSealed = b
			migrated++
		}
	}

	return migrated, r.persistLocked()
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

// CreateTenant legt einen isolierten Mandanten inkl. Tenant-DEK an.
func (r *Repository) CreateTenant(scope AccessScope, slug, name, email string) (*Tenant, error) {
	if !scope.IsSuperAdmin {
		return nil, ErrTenantAccessDenied
	}
	cleanSlug := NormalizeSlug(slug)
	if !validSlugRegex.MatchString(cleanSlug) {
		return nil, errors.New("ungültiger Mandanten-Slug (mindestens 2 Zeichen, Kleinbuchstaben/Zahlen/Bindestrich)")
	}
	name = strings.TrimSpace(name)
	email = strings.TrimSpace(email)
	if name == "" || email == "" {
		return nil, errors.New("Mandantenname und Kontakt-E-Mail sind Pflichtfelder")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	for _, existing := range r.state.Tenants {
		if existing.Slug == cleanSlug {
			return nil, fmt.Errorf("Mandanten-Slug %q existiert bereits", cleanSlug)
		}
	}
	id := NewUUID()
	wrappedDEK, err := r.vault.GenerateTenantDEK(id)
	if err != nil {
		return nil, err
	}
	t := &Tenant{
		ID:                id,
		Slug:              cleanSlug,
		Name:              name,
		ContactEmail:      email,
		WrappedDEK:        wrappedDEK,
		AgentUpdatePolicy: "maintenance_window",
		IPAllowlist:       []string{},
		Active:            true,
		CreatedAt:         time.Now().UTC(),
	}
	r.state.Tenants[id] = t
	return t, r.persistLocked()
}

func (r *Repository) GetTenant(scope AccessScope, tenantID string) (*Tenant, error) {
	if err := AssertScope(scope, tenantID); err != nil {
		return nil, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.state.Tenants[tenantID]
	if !ok {
		return nil, errors.New("Mandant nicht gefunden")
	}
	cp := *t
	return &cp, nil
}

func (r *Repository) GetTenantBySlug(slug string) (*Tenant, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, t := range r.state.Tenants {
		if t.Slug == slug {
			cp := *t
			return &cp, nil
		}
	}
	return nil, errors.New("Mandant nicht gefunden")
}

func (r *Repository) ListTenants(scope AccessScope) []*Tenant {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Tenant, 0)
	for _, t := range r.state.Tenants {
		if scope.IsSuperAdmin || scope.TenantID == t.ID {
			cp := *t
			out = append(out, &cp)
		}
	}
	return out
}

// --- Users ---

var ErrLastSuperAdmin = errors.New("der letzte aktive GlobalSuperAdmin kann nicht gelöscht, deaktiviert oder herabgestuft werden")

func (r *Repository) countActiveSuperAdminsLocked() int {
	n := 0
	for _, u := range r.state.Users {
		if !u.Disabled && u.GlobalRole == "GlobalSuperAdmin" {
			n++
		}
	}
	return n
}

func (r *Repository) SaveUser(scope AccessScope, u *User) error {
	if u.TenantID == "" && !scope.IsSuperAdmin {
		return ErrTenantAccessDenied
	}
	if u.TenantID != "" {
		if err := AssertScope(scope, u.TenantID); err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if u.ID == "" {
		for _, existing := range r.state.Users {
			if strings.EqualFold(existing.Username, u.Username) {
				return errors.New("Benutzername existiert bereits")
			}
		}
		u.ID = NewUUID()
		u.CreatedAt = time.Now().UTC()
	} else if prev, exists := r.state.Users[u.ID]; exists {
		if !prev.Disabled && prev.GlobalRole == "GlobalSuperAdmin" && (u.Disabled || u.GlobalRole != "GlobalSuperAdmin") {
			if r.countActiveSuperAdminsLocked() <= 1 {
				return ErrLastSuperAdmin
			}
		}
		// Sitzungs-Invalidierung: Die Token-Version wird ausschliesslich serverseitig geführt.
		u.TokenVersion = prev.TokenVersion
		if prev.PasswordHash != u.PasswordHash || prev.GlobalRole != u.GlobalRole ||
			prev.TenantRole != u.TenantRole || prev.TenantID != u.TenantID ||
			prev.Disabled != u.Disabled || prev.TOTPEnabled != u.TOTPEnabled {
			u.TokenVersion++
		}
	}
	cp := *u
	r.state.Users[u.ID] = &cp
	return r.persistLocked()
}

func (r *Repository) DeleteUser(scope AccessScope, userID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.state.Users[userID]
	if !ok {
		return errors.New("Benutzer nicht gefunden")
	}
	if u.TenantID == "" && !scope.IsSuperAdmin {
		return ErrTenantAccessDenied
	}
	if u.TenantID != "" {
		if err := AssertScope(scope, u.TenantID); err != nil {
			return err
		}
	}
	if !u.Disabled && u.GlobalRole == "GlobalSuperAdmin" && r.countActiveSuperAdminsLocked() <= 1 {
		return ErrLastSuperAdmin
	}
	delete(r.state.Users, userID)
	return r.persistLocked()
}

func (r *Repository) GetUserByID(userID string) (*User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	u, ok := r.state.Users[userID]
	if !ok {
		return nil, errors.New("Benutzer nicht gefunden")
	}
	cp := *u
	return &cp, nil
}

func (r *Repository) FindUserByUsername(username string) (*User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, u := range r.state.Users {
		if strings.EqualFold(u.Username, username) {
			cp := *u
			return &cp, nil
		}
	}
	return nil, errors.New("Benutzer nicht gefunden")
}

func (r *Repository) ListUsers(scope AccessScope) []*User {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*User, 0)
	for _, u := range r.state.Users {
		if scope.IsSuperAdmin || (u.TenantID != "" && u.TenantID == scope.TenantID) {
			cp := *u
			cp.PasswordHash = ""
			out = append(out, &cp)
		}
	}
	return out
}

// --- Certificate Authorities ---

func (r *Repository) SaveCA(scope AccessScope, ca *CertificateAuthority) error {
	if err := AssertScope(scope, ca.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if ca.ID == "" {
		ca.ID = NewUUID()
		ca.CreatedAt = time.Now().UTC()
	}
	cp := *ca
	r.state.CAs[ca.ID] = &cp
	return r.persistLocked()
}

func (r *Repository) GetCA(scope AccessScope, caID string) (*CertificateAuthority, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ca, ok := r.state.CAs[caID]
	if !ok {
		return nil, errors.New("CA nicht gefunden")
	}
	if err := AssertScope(scope, ca.TenantID); err != nil {
		return nil, err
	}
	cp := *ca
	return &cp, nil
}

func (r *Repository) GetCABySlugUnauthenticated(caSlug string) (*CertificateAuthority, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, ca := range r.state.CAs {
		if ca.Slug == caSlug || ca.ID == caSlug {
			cp := *ca
			return &cp, nil
		}
	}
	return nil, errors.New("CA nicht gefunden")
}

// NextCRLNumber erhöht die persistierte CRL-Nummer der CA und liefert die neue Nummer
// (RFC 5280 §5.2.3: streng monoton steigend, ein Wert pro ausgestellter CRL).
func (r *Repository) NextCRLNumber(caID string) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ca, ok := r.state.CAs[caID]
	if !ok {
		return 0, errors.New("CA nicht gefunden")
	}
	if ca.CRLNumber < 1 {
		ca.CRLNumber = 1
	} else {
		ca.CRLNumber++
	}
	n := ca.CRLNumber
	if err := r.persistLocked(); err != nil {
		return 0, err
	}
	return n, nil
}

func matchesTenantFilter(scope AccessScope, itemTenantID string) bool {
	if scope.TenantID != "" {
		return itemTenantID == scope.TenantID
	}
	return scope.IsSuperAdmin
}

func (r *Repository) ListCAs(scope AccessScope) []*CertificateAuthority {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*CertificateAuthority, 0)
	for _, ca := range r.state.CAs {
		if matchesTenantFilter(scope, ca.TenantID) {
			cp := *ca
			out = append(out, &cp)
		}
	}
	return out
}

// --- Certificates ---

func (r *Repository) SaveCertificate(scope AccessScope, cert *Certificate) error {
	if err := AssertScope(scope, cert.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if cert.ID == "" {
		cert.ID = NewUUID()
		cert.CreatedAt = time.Now().UTC()
	}
	cp := *cert
	r.state.Certificates[cert.ID] = &cp
	return r.persistLocked()
}

func (r *Repository) GetCertificate(scope AccessScope, certID string) (*Certificate, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.state.Certificates[certID]
	if !ok {
		return nil, errors.New("Zertifikat nicht gefunden")
	}
	if err := AssertScope(scope, c.TenantID); err != nil {
		return nil, err
	}
	cp := *c
	return &cp, nil
}

func (r *Repository) ListCertificates(scope AccessScope) []*Certificate {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Certificate, 0)
	for _, c := range r.state.Certificates {
		if matchesTenantFilter(scope, c.TenantID) {
			cp := *c
			out = append(out, &cp)
		}
	}
	return out
}

func (r *Repository) ListRevokedByCA(caID string) []*Certificate {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Certificate, 0)
	for _, c := range r.state.Certificates {
		if c.IssuingCAID == caID && c.Status == "revoked" {
			cp := *c
			out = append(out, &cp)
		}
	}
	return out
}

func (r *Repository) FindCertBySerial(caID, serialHex string) (*Certificate, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, c := range r.state.Certificates {
		if c.IssuingCAID == caID && c.SerialNumber == serialHex {
			cp := *c
			return &cp, nil
		}
	}
	return nil, errors.New("Seriennummer unbekannt")
}

// --- DNS Providers, ACME Accounts & EAB Tokens ---

func (r *Repository) SaveDNSProvider(scope AccessScope, p *DNSProvider) error {
	if err := AssertScope(scope, p.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if p.ID == "" {
		p.ID = NewUUID()
		p.CreatedAt = time.Now().UTC()
	}
	cp := *p
	r.state.DNSProviders[p.ID] = &cp
	return r.persistLocked()
}

func (r *Repository) ListDNSProviders(scope AccessScope) []*DNSProvider {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*DNSProvider, 0)
	for _, p := range r.state.DNSProviders {
		if matchesTenantFilter(scope, p.TenantID) {
			cp := *p
			out = append(out, &cp)
		}
	}
	return out
}

func (r *Repository) GetDNSProvider(scope AccessScope, id string) (*DNSProvider, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.state.DNSProviders[id]
	if !ok {
		return nil, errors.New("DNS-Provider nicht gefunden")
	}
	if err := AssertScope(scope, p.TenantID); err != nil {
		return nil, err
	}
	cp := *p
	return &cp, nil
}

func (r *Repository) DeleteDNSProvider(scope AccessScope, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.state.DNSProviders[id]
	if !ok {
		return errors.New("DNS-Provider nicht gefunden")
	}
	if err := AssertScope(scope, p.TenantID); err != nil {
		return err
	}
	delete(r.state.DNSProviders, id)
	return r.persistLocked()
}

func (r *Repository) SaveACMEAccount(scope AccessScope, acc *ACMEAccount) error {
	if err := AssertScope(scope, acc.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if acc.ID == "" {
		acc.ID = NewUUID()
		acc.CreatedAt = time.Now().UTC()
	}
	cp := *acc
	r.state.ACMEAccounts[acc.ID] = &cp
	return r.persistLocked()
}

func (r *Repository) GetACMEAccount(scope AccessScope, id string) (*ACMEAccount, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	acc, ok := r.state.ACMEAccounts[id]
	if !ok {
		return nil, errors.New("ACME-Account nicht gefunden")
	}
	if err := AssertScope(scope, acc.TenantID); err != nil {
		return nil, err
	}
	cp := *acc
	return &cp, nil
}

func (r *Repository) ListACMEAccounts(scope AccessScope) []*ACMEAccount {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*ACMEAccount, 0)
	for _, acc := range r.state.ACMEAccounts {
		if matchesTenantFilter(scope, acc.TenantID) {
			cp := *acc
			out = append(out, &cp)
		}
	}
	return out
}

func (r *Repository) DeleteACMEAccount(scope AccessScope, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	acc, ok := r.state.ACMEAccounts[id]
	if !ok {
		return errors.New("ACME-Account nicht gefunden")
	}
	if err := AssertScope(scope, acc.TenantID); err != nil {
		return err
	}
	delete(r.state.ACMEAccounts, id)
	return r.persistLocked()
}

func (r *Repository) SaveEABToken(scope AccessScope, tok *EABToken) error {
	if err := AssertScope(scope, tok.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if tok.ID == "" {
		tok.ID = NewUUID()
		tok.CreatedAt = time.Now().UTC()
	}
	cp := *tok
	r.state.EABTokens[tok.ID] = &cp
	return r.persistLocked()
}

func (r *Repository) FindEABByKID(kid string) (*EABToken, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, t := range r.state.EABTokens {
		if t.KID == kid && !t.Revoked {
			cp := *t
			return &cp, nil
		}
	}
	return nil, errors.New("EAB-Token nicht gefunden oder widerrufen")
}

func (r *Repository) ListEABTokens(scope AccessScope) []*EABToken {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*EABToken, 0)
	for _, t := range r.state.EABTokens {
		if matchesTenantFilter(scope, t.TenantID) {
			cp := *t
			out = append(out, &cp)
		}
	}
	return out
}

func (r *Repository) RevokeEABToken(scope AccessScope, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.state.EABTokens[id]
	if !ok {
		return errors.New("EAB-Token nicht gefunden")
	}
	if err := AssertScope(scope, t.TenantID); err != nil {
		return err
	}
	t.Revoked = true
	return r.persistLocked()
}

// --- CRL Publishers, Targets, Agents, Jobs, Endpoints & Incidents ---

func (r *Repository) SavePublisher(scope AccessScope, pub *CRLPublisher) error {
	if err := AssertScope(scope, pub.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if pub.ID == "" {
		pub.ID = NewUUID()
		pub.CreatedAt = time.Now().UTC()
	}
	cp := *pub
	r.state.Publishers[pub.ID] = &cp
	return r.persistLocked()
}

func (r *Repository) ListPublishersByCA(scope AccessScope, caID string) []*CRLPublisher {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*CRLPublisher, 0)
	for _, p := range r.state.Publishers {
		if matchesTenantFilter(scope, p.TenantID) && (caID == "" || p.CAID == caID) {
			cp := *p
			out = append(out, &cp)
		}
	}
	return out
}

func (r *Repository) GetPublisher(scope AccessScope, id string) (*CRLPublisher, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.state.Publishers[id]
	if !ok {
		return nil, errors.New("CRL-Publisher nicht gefunden")
	}
	if err := AssertScope(scope, p.TenantID); err != nil {
		return nil, err
	}
	cp := *p
	return &cp, nil
}

func (r *Repository) DeletePublisher(scope AccessScope, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.state.Publishers[id]
	if !ok {
		return errors.New("CRL-Publisher nicht gefunden")
	}
	if err := AssertScope(scope, p.TenantID); err != nil {
		return err
	}
	delete(r.state.Publishers, id)
	return r.persistLocked()
}

func (r *Repository) SaveTarget(scope AccessScope, t *Target) error {
	if err := AssertScope(scope, t.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if t.ID == "" {
		t.ID = NewUUID()
		t.CreatedAt = time.Now().UTC()
	}
	cp := *t
	r.state.Targets[t.ID] = &cp
	return r.persistLocked()
}

func (r *Repository) GetTarget(scope AccessScope, id string) (*Target, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.state.Targets[id]
	if !ok {
		return nil, errors.New("Zielsystem nicht gefunden")
	}
	if err := AssertScope(scope, t.TenantID); err != nil {
		return nil, err
	}
	cp := *t
	return &cp, nil
}

func (r *Repository) ListTargets(scope AccessScope) []*Target {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Target, 0)
	for _, t := range r.state.Targets {
		if matchesTenantFilter(scope, t.TenantID) {
			cp := *t
			out = append(out, &cp)
		}
	}
	return out
}

func (r *Repository) DeleteTarget(scope AccessScope, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.state.Targets[id]
	if !ok {
		return errors.New("Zielsystem nicht gefunden")
	}
	if err := AssertScope(scope, t.TenantID); err != nil {
		return err
	}
	delete(r.state.Targets, id)
	return r.persistLocked()
}

func (r *Repository) SaveAgent(scope AccessScope, a *Agent) error {
	if err := AssertScope(scope, a.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if a.ID == "" {
		a.ID = NewUUID()
		a.CreatedAt = time.Now().UTC()
	}
	cp := *a
	r.state.Agents[a.ID] = &cp
	return r.persistLocked()
}

func (r *Repository) ListAgents(scope AccessScope) []*Agent {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Agent, 0)
	for _, a := range r.state.Agents {
		if matchesTenantFilter(scope, a.TenantID) {
			cp := *a
			out = append(out, &cp)
		}
	}
	return out
}

func (r *Repository) DeleteAgent(scope AccessScope, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.state.Agents[id]
	if !ok {
		return errors.New("Agent nicht gefunden")
	}
	if err := AssertScope(scope, a.TenantID); err != nil {
		return err
	}
	delete(r.state.Agents, id)
	return r.persistLocked()
}

// LookupAgentIdentity liefert (ohne Scope, nur für die interne mTLS-Authentisierung) den Agenten,
// die Zertifikate der Mandanten-CAs und den Widerrufsstatus des Client-Zertifikats mit dem gegebenen SHA-256-Fingerprint.
func (r *Repository) LookupAgentIdentity(agentID, thumbprintSHA256 string) (agent *Agent, cas []*CertificateAuthority, certRevoked bool, err error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.state.Agents[agentID]
	if !ok {
		return nil, nil, false, errors.New("agent unbekannt")
	}
	cp := *a
	for _, ca := range r.state.CAs {
		if ca.TenantID == a.TenantID && ca.CertPEM != "" {
			c := *ca
			c.PrivateKeySealed = nil
			cas = append(cas, &c)
		}
	}
	for _, c := range r.state.Certificates {
		if c.TenantID == a.TenantID && strings.EqualFold(c.ThumbprintSHA256, thumbprintSHA256) {
			certRevoked = c.RevokedAt != nil || c.Status == "revoked"
			break
		}
	}
	return &cp, cas, certRevoked, nil
}

func (r *Repository) TouchAgentHeartbeat(agentID, version, osArch string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.state.Agents[agentID]
	if !ok {
		return
	}
	a.LastSeenAt = time.Now().UTC()
	a.Status = "online"
	if version != "" {
		a.Version = version
	}
	if osArch != "" {
		a.OSArch = osArch
	}
	_ = r.persistLocked()
}

func (r *Repository) EnqueueAgentJob(scope AccessScope, job *AgentJob) error {
	if err := AssertScope(scope, job.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if job.ID == "" {
		job.ID = NewUUID()
		job.CreatedAt = time.Now().UTC()
	}
	job.State = "queued"
	cp := *job
	// Nutzlast (enthält Private Key & Zugangsdaten) nie im Klartext im Zustand ablegen.
	if r.vault != nil && len(cp.PayloadJSON) > 0 {
		t, ok := r.state.Tenants[cp.TenantID]
		if !ok {
			return errors.New("Mandant für Agent-Job nicht gefunden")
		}
		sealed, err := r.vault.SealTenantSecret(cp.TenantID, t.WrappedDEK, "agent_job", cp.ID, cp.PayloadJSON)
		if err != nil {
			return fmt.Errorf("agent-job nutzlast konnte nicht verschlüsselt werden: %w", err)
		}
		cp.PayloadSealed = sealed
		cp.PayloadJSON = nil
	}
	r.state.AgentJobs[job.ID] = &cp
	return r.persistLocked()
}

const (
	agentJobLeaseTimeout = 10 * time.Minute // nicht quittierte Jobs werden danach erneut ausgeliefert
	agentJobMaxAge       = 24 * time.Hour   // nie abgeholte Jobs verfallen (inkl. Löschung der Nutzlast)
)

// scrubJobLocked entfernt die sensible Nutzlast eines Jobs unwiderruflich.
func scrubJobLocked(j *AgentJob) {
	j.PayloadJSON = nil
	j.PayloadSealed = nil
}

// LeaseAgentJobs liefert fällige Jobs des Agenten aus. Die Nutzlast wird erst hier – und nur für die
// Antwort – entschlüsselt. Abgelaufene Jobs werden verworfen, verwaiste Leases erneut ausgeliefert.
func (r *Repository) LeaseAgentJobs(agentID string) []*AgentJob {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	changed := false
	out := make([]*AgentJob, 0)
	for _, j := range r.state.AgentJobs {
		if (j.State == "queued" || j.State == "leased") && now.Sub(j.CreatedAt) > agentJobMaxAge {
			j.State = "expired"
			j.ResultMessage = "Auftrag nicht rechtzeitig abgeholt"
			scrubJobLocked(j)
			changed = true
			continue
		}
		if j.AgentID != agentID {
			continue
		}
		orphaned := j.State == "leased" && j.LeasedAt != nil && now.Sub(*j.LeasedAt) > agentJobLeaseTimeout
		if j.State != "queued" && !orphaned {
			continue
		}
		cp := *j
		if j.PayloadSealed != nil && r.vault != nil {
			t, ok := r.state.Tenants[j.TenantID]
			if !ok {
				continue
			}
			plain, err := r.vault.OpenTenantSecret(j.TenantID, t.WrappedDEK, "agent_job", j.ID, j.PayloadSealed)
			if err != nil {
				j.State = "failed"
				j.ResultMessage = "Nutzlast nicht entschlüsselbar"
				scrubJobLocked(j)
				changed = true
				continue
			}
			cp.PayloadJSON = plain
			cp.PayloadSealed = nil
		}
		j.State = "leased"
		j.LeasedAt = &now
		changed = true
		out = append(out, &cp)
	}
	if changed {
		_ = r.persistLocked()
	}
	return out
}

func (r *Repository) CompleteAgentJob(agentID, jobID string, success bool, message string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, ok := r.state.AgentJobs[jobID]
	if !ok || j.AgentID != agentID {
		return errors.New("Agent-Job nicht gefunden")
	}
	if j.State != "leased" {
		return errors.New("Agent-Job ist nicht im Zustand 'leased'")
	}
	now := time.Now().UTC()
	scrubJobLocked(j) // Private Key & Zugangsdaten sofort nach Abschluss löschen
	j.CompletedAt = &now
	if len(message) > 2000 {
		message = message[:2000]
	}
	j.ResultMessage = message
	if success {
		j.State = "completed"
	} else {
		j.State = "failed"
	}
	return r.persistLocked()
}

func (r *Repository) SaveEndpoint(scope AccessScope, ep *MonitoredEndpoint) error {
	if err := AssertScope(scope, ep.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if ep.ID == "" {
		ep.ID = NewUUID()
		ep.CreatedAt = time.Now().UTC()
	}
	cp := *ep
	r.state.Endpoints[ep.ID] = &cp
	return r.persistLocked()
}

func (r *Repository) ListEndpoints(scope AccessScope) []*MonitoredEndpoint {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*MonitoredEndpoint, 0)
	for _, ep := range r.state.Endpoints {
		if matchesTenantFilter(scope, ep.TenantID) {
			cp := *ep
			out = append(out, &cp)
		}
	}
	return out
}

func (r *Repository) GetEndpoint(scope AccessScope, id string) (*MonitoredEndpoint, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ep, ok := r.state.Endpoints[id]
	if !ok {
		return nil, errors.New("Überwachungsendpunkt nicht gefunden")
	}
	if err := AssertScope(scope, ep.TenantID); err != nil {
		return nil, err
	}
	cp := *ep
	return &cp, nil
}

func (r *Repository) DeleteEndpoint(scope AccessScope, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	ep, ok := r.state.Endpoints[id]
	if !ok {
		return errors.New("Überwachungsendpunkt nicht gefunden")
	}
	if err := AssertScope(scope, ep.TenantID); err != nil {
		return err
	}
	delete(r.state.Endpoints, id)
	return r.persistLocked()
}

func (r *Repository) ResolveIncidentByID(scope AccessScope, id string) (*Incident, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	inc, ok := r.state.Incidents[id]
	if !ok {
		return nil, errors.New("Incident nicht gefunden")
	}
	if err := AssertScope(scope, inc.TenantID); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	inc.State = "resolved"
	inc.ResolvedAt = &now
	cp := *inc
	return &cp, r.persistLocked()
}

func (r *Repository) GetAlertConfig(scope AccessScope, tenantID string) *AlertChannelConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if err := AssertScope(scope, tenantID); err != nil {
		return nil
	}
	cfg, ok := r.state.AlertConfigs[tenantID]
	if !ok {
		return &AlertChannelConfig{TenantID: tenantID, SMTPTo: []string{}}
	}
	cp := *cfg
	if cp.SMTPTo == nil {
		cp.SMTPTo = []string{}
	}
	return &cp
}

func (r *Repository) SaveAlertConfig(scope AccessScope, cfg *AlertChannelConfig) error {
	if err := AssertScope(scope, cfg.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cfg.UpdatedAt = time.Now().UTC()
	cp := *cfg
	if cp.SMTPTo == nil {
		cp.SMTPTo = []string{}
	}
	r.state.AlertConfigs[cfg.TenantID] = &cp
	return r.persistLocked()
}

func (r *Repository) GetSSOConfig() *SSOProviderConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.state.SSOConfig == nil {
		return &SSOProviderConfig{ADDefaultRole: "TenantAuditor", EntraDefaultRole: "TenantAuditor"}
	}
	cp := *r.state.SSOConfig
	return &cp
}

func (r *Repository) SaveSSOConfig(scope AccessScope, cfg *SSOProviderConfig) error {
	if !scope.IsSuperAdmin {
		return ErrTenantAccessDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cfg.UpdatedAt = time.Now().UTC()
	cp := *cfg
	r.state.SSOConfig = &cp
	return r.persistLocked()
}

func (r *Repository) IsWinCAEnabled() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.state.SystemSettings != nil {
		return r.state.SystemSettings.WinCAEnabled
	}
	return r.state.WinCAEnabled
}

func (r *Repository) IsPublicACMEEnabled() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.state.SystemSettings != nil {
		return r.state.SystemSettings.PublicACMEEnabled
	}
	return true
}

func (r *Repository) IsInternalPKIEnabled() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.state.SystemSettings != nil {
		return r.state.SystemSettings.InternalPKIEnabled
	}
	return true
}

func (r *Repository) SetWinCAEnabled(scope AccessScope, enabled bool) error {
	if !scope.IsSuperAdmin {
		return ErrTenantAccessDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state.WinCAEnabled = enabled
	if r.state.SystemSettings != nil {
		r.state.SystemSettings.WinCAEnabled = enabled
		r.state.SystemSettings.UpdatedAt = time.Now().UTC()
	}
	return r.persistLocked()
}

func (r *Repository) GetSystemSettings(defaults SystemRuntimeSettings) SystemRuntimeSettings {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.state.SystemSettings == nil {
		defaults.WinCAEnabled = r.state.WinCAEnabled
		return defaults
	}
	out := *r.state.SystemSettings
	if out.AdminListenAddr == "" {
		out.AdminListenAddr = defaults.AdminListenAddr
	}
	if out.EnrollListenAddr == "" {
		out.EnrollListenAddr = defaults.EnrollListenAddr
	}
	if out.CRLListenAddr == "" {
		out.CRLListenAddr = defaults.CRLListenAddr
	}
	if out.WinCAListenAddr == "" {
		out.WinCAListenAddr = defaults.WinCAListenAddr
	}
	if out.AgentListenAddr == "" {
		out.AgentListenAddr = defaults.AgentListenAddr
	}
	if out.AdminIPAllowlistCSV == "" {
		out.AdminIPAllowlistCSV = defaults.AdminIPAllowlistCSV
	}
	if out.ACMEIPAllowlistCSV == "" {
		out.ACMEIPAllowlistCSV = defaults.ACMEIPAllowlistCSV
	}
	if out.WinCAIPAllowlistCSV == "" {
		out.WinCAIPAllowlistCSV = defaults.WinCAIPAllowlistCSV
	}
	if out.AgentIPAllowlistCSV == "" {
		out.AgentIPAllowlistCSV = defaults.AgentIPAllowlistCSV
	}
	if out.BaseDomain == "" {
		out.BaseDomain = defaults.BaseDomain
	}
	if out.PublicCRLBaseURL == "" {
		out.PublicCRLBaseURL = defaults.PublicCRLBaseURL
	}
	return out
}

func (r *Repository) UpdateSystemSettings(scope AccessScope, s SystemRuntimeSettings) error {
	if !scope.IsSuperAdmin {
		return ErrTenantAccessDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s.UpdatedAt = time.Now().UTC()
	cp := s
	r.state.SystemSettings = &cp
	r.state.WinCAEnabled = s.WinCAEnabled
	return r.persistLocked()
}

func (r *Repository) GetADEnrollmentConfig() *ADEnrollmentConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.state.ADEnrollCfg == nil {
		return &ADEnrollmentConfig{
			AllowComputerTemplate: true,
			AllowUserTemplate:     true,
			AllowDCTemplate:       false,
			EmbedSIDExtension:     true,
			ValidityDays:          365,
			ProvisionerUser:       "autocert-gpo",
		}
	}
	cp := *r.state.ADEnrollCfg
	return &cp
}

func (r *Repository) SaveADEnrollmentConfig(scope AccessScope, cfg *ADEnrollmentConfig) error {
	if !scope.IsSuperAdmin {
		return ErrTenantAccessDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if cfg.ValidityDays <= 0 {
		cfg.ValidityDays = 365
	}
	cfg.UpdatedAt = time.Now().UTC()
	cp := *cfg
	r.state.ADEnrollCfg = &cp
	return r.persistLocked()
}

func (r *Repository) UpsertIncident(scope AccessScope, inc *Incident) (*Incident, bool, error) {
	if err := AssertScope(scope, inc.TenantID); err != nil {
		return nil, false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, existing := range r.state.Incidents {
		if existing.TenantID == inc.TenantID && existing.DedupKey == inc.DedupKey && existing.State != "resolved" {
			existing.Details = inc.Details
			existing.Severity = inc.Severity
			cp := *existing
			return &cp, false, r.persistLocked()
		}
	}

	inc.ID = NewUUID()
	inc.State = "open"
	inc.OpenedAt = time.Now().UTC()
	cp := *inc
	r.state.Incidents[inc.ID] = &cp
	return &cp, true, r.persistLocked()
}

func (r *Repository) ResolveIncidentByDedupKey(scope AccessScope, tenantID, dedupKey string) (*Incident, bool, error) {
	if err := AssertScope(scope, tenantID); err != nil {
		return nil, false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, existing := range r.state.Incidents {
		if existing.TenantID == tenantID && existing.DedupKey == dedupKey && existing.State != "resolved" {
			now := time.Now().UTC()
			existing.State = "resolved"
			existing.ResolvedAt = &now
			cp := *existing
			return &cp, true, r.persistLocked()
		}
	}
	return nil, false, nil
}

func (r *Repository) ListIncidents(scope AccessScope) []*Incident {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Incident, 0)
	for _, inc := range r.state.Incidents {
		if matchesTenantFilter(scope, inc.TenantID) {
			cp := *inc
			out = append(out, &cp)
		}
	}
	return out
}

// ExportSnapshot serialisiert den gesamten Zustand für verschlüsselte Backups.
func (r *Repository) ExportSnapshot() ([]byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return json.MarshalIndent(r.state, "", "  ")
}

func (r *Repository) persistLocked() error {
	if r.backend != nil {
		var auditEntries []audit.Entry
		if r.auditLog != nil {
			auditEntries = r.auditLog.All()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := r.backend.SaveState(ctx, r.vault.IsEncryptionEnabled(), &r.state, auditEntries); err != nil {
			return err
		}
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
	return nil
}
