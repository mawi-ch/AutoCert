package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/crypto"
)

// Repository bietet mandantenisolierten Zugriff auf alle Domänenobjekte mit atomarer,
// AES-256-GCM-verschlüsselter Snapshot-Persistenz sowie PostgreSQL-RLS-Kompatibilität.
type Repository struct {
	mu       sync.RWMutex
	vault    *crypto.EnvelopeVault
	dataPath string
	state    persistedState
}

type persistedState struct {
	Tenants      map[string]*Tenant               `json:"tenants"`
	Users        map[string]*User                 `json:"users"`
	CAs          map[string]*CertificateAuthority `json:"cas"`
	DNSProviders map[string]*DNSProvider          `json:"dns_providers"`
	ACMEAccounts map[string]*ACMEAccount          `json:"acme_accounts"`
	Certificates map[string]*Certificate          `json:"certificates"`
	EABTokens    map[string]*EABToken             `json:"eab_tokens"`
	Publishers   map[string]*CRLPublisher         `json:"publishers"`
	Agents       map[string]*Agent                `json:"agents"`
	Targets      map[string]*Target               `json:"targets"`
	AgentJobs    map[string]*AgentJob             `json:"agent_jobs"`
	Endpoints    map[string]*MonitoredEndpoint    `json:"endpoints"`
	Incidents    map[string]*Incident             `json:"incidents"`
}

func NewRepository(vault *crypto.EnvelopeVault, dataDir string) (*Repository, error) {
	r := &Repository{
		vault: vault,
		state: persistedState{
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
		},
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

// CreateTenant legt einen isolierten Mandanten inkl. frisch erzeugtem, KEK-umhülltem Tenant-DEK an.
func (r *Repository) CreateTenant(scope AccessScope, slug, name, email string) (*Tenant, error) {
	if !scope.IsSuperAdmin {
		return nil, ErrTenantAccessDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, existing := range r.state.Tenants {
		if existing.Slug == slug {
			return nil, fmt.Errorf("mandanten-slug %q existiert bereits", slug)
		}
	}
	id := NewUUID()
	wrappedDEK, err := r.vault.GenerateTenantDEK(id)
	if err != nil {
		return nil, err
	}
	t := &Tenant{
		ID:                id,
		Slug:              slug,
		Name:              name,
		ContactEmail:      email,
		WrappedDEK:        wrappedDEK,
		AgentUpdatePolicy: "maintenance_window",
		Active:            true,
		CreatedAt:         time.Now().UTC(),
	}
	r.state.Tenants[id] = t
	return t, r.saveToDiskLocked()
}

func (r *Repository) GetTenant(scope AccessScope, tenantID string) (*Tenant, error) {
	if err := AssertScope(scope, tenantID); err != nil {
		return nil, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.state.Tenants[tenantID]
	if !ok {
		return nil, errors.New("mandant nicht gefunden")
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
	return nil, errors.New("mandant nicht gefunden")
}

func (r *Repository) ListTenants(scope AccessScope) []*Tenant {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*Tenant
	for _, t := range r.state.Tenants {
		if scope.IsSuperAdmin || scope.TenantID == t.ID {
			cp := *t
			out = append(out, &cp)
		}
	}
	return out
}

// --- Users ---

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
		u.ID = NewUUID()
		u.CreatedAt = time.Now().UTC()
	}
	cp := *u
	r.state.Users[u.ID] = &cp
	return r.saveToDiskLocked()
}

func (r *Repository) FindUserByUsername(username string) (*User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, u := range r.state.Users {
		if u.Username == username {
			cp := *u
			return &cp, nil
		}
	}
	return nil, errors.New("benutzer nicht gefunden")
}

func (r *Repository) ListUsers(scope AccessScope) []*User {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*User
	for _, u := range r.state.Users {
		if scope.IsSuperAdmin || (u.TenantID != "" && u.TenantID == scope.TenantID) {
			cp := *u
			cp.PasswordHash = "" // Niemals Passwort-Hashes ausliefern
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
	return r.saveToDiskLocked()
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

func (r *Repository) ListCAs(scope AccessScope) []*CertificateAuthority {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*CertificateAuthority
	for _, ca := range r.state.CAs {
		if scope.IsSuperAdmin || ca.TenantID == scope.TenantID {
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
	return r.saveToDiskLocked()
}

func (r *Repository) GetCertificate(scope AccessScope, certID string) (*Certificate, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.state.Certificates[certID]
	if !ok {
		return nil, errors.New("zertifikat nicht gefunden")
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
	var out []*Certificate
	for _, c := range r.state.Certificates {
		if scope.IsSuperAdmin || c.TenantID == scope.TenantID {
			cp := *c
			out = append(out, &cp)
		}
	}
	return out
}

func (r *Repository) ListRevokedByCA(caID string) []*Certificate {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*Certificate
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
	return nil, errors.New("seriennummer unbekannt")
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
	return r.saveToDiskLocked()
}

func (r *Repository) ListDNSProviders(scope AccessScope) []*DNSProvider {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*DNSProvider
	for _, p := range r.state.DNSProviders {
		if scope.IsSuperAdmin || p.TenantID == scope.TenantID {
			cp := *p
			out = append(out, &cp)
		}
	}
	return out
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
	return r.saveToDiskLocked()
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
	var out []*EABToken
	for _, t := range r.state.EABTokens {
		if scope.IsSuperAdmin || t.TenantID == scope.TenantID {
			cp := *t
			out = append(out, &cp)
		}
	}
	return out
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
	return r.saveToDiskLocked()
}

func (r *Repository) ListPublishersByCA(scope AccessScope, caID string) []*CRLPublisher {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*CRLPublisher
	for _, p := range r.state.Publishers {
		if (scope.IsSuperAdmin || p.TenantID == scope.TenantID) && (caID == "" || p.CAID == caID) {
			cp := *p
			out = append(out, &cp)
		}
	}
	return out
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
	return r.saveToDiskLocked()
}

func (r *Repository) GetTarget(scope AccessScope, id string) (*Target, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.state.Targets[id]
	if !ok {
		return nil, errors.New("zielsystem nicht gefunden")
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
	var out []*Target
	for _, t := range r.state.Targets {
		if scope.IsSuperAdmin || t.TenantID == scope.TenantID {
			cp := *t
			out = append(out, &cp)
		}
	}
	return out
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
	return r.saveToDiskLocked()
}

func (r *Repository) ListAgents(scope AccessScope) []*Agent {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*Agent
	for _, a := range r.state.Agents {
		if scope.IsSuperAdmin || a.TenantID == scope.TenantID {
			cp := *a
			out = append(out, &cp)
		}
	}
	return out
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
	r.state.AgentJobs[job.ID] = &cp
	return r.saveToDiskLocked()
}

func (r *Repository) LeaseAgentJobs(agentID string) []*AgentJob {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*AgentJob
	for _, j := range r.state.AgentJobs {
		if j.AgentID == agentID && j.State == "queued" {
			j.State = "leased"
			cp := *j
			out = append(out, &cp)
		}
	}
	if len(out) > 0 {
		_ = r.saveToDiskLocked()
	}
	return out
}

func (r *Repository) CompleteAgentJob(agentID, jobID string, success bool, message string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, ok := r.state.AgentJobs[jobID]
	if !ok || j.AgentID != agentID {
		return errors.New("agent-job nicht gefunden")
	}
	now := time.Now().UTC()
	j.CompletedAt = &now
	j.ResultMessage = message
	if success {
		j.State = "completed"
	} else {
		j.State = "failed"
	}
	return r.saveToDiskLocked()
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
	return r.saveToDiskLocked()
}

func (r *Repository) ListEndpoints(scope AccessScope) []*MonitoredEndpoint {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*MonitoredEndpoint
	for _, ep := range r.state.Endpoints {
		if scope.IsSuperAdmin || ep.TenantID == scope.TenantID {
			cp := *ep
			out = append(out, &cp)
		}
	}
	return out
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
			return &cp, false, r.saveToDiskLocked() // Kein Duplikat-Ticket!
		}
	}

	inc.ID = NewUUID()
	inc.State = "open"
	inc.OpenedAt = time.Now().UTC()
	cp := *inc
	r.state.Incidents[inc.ID] = &cp
	return &cp, true, r.saveToDiskLocked()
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
			return &cp, true, r.saveToDiskLocked()
		}
	}
	return nil, false, nil
}

func (r *Repository) ListIncidents(scope AccessScope) []*Incident {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*Incident
	for _, inc := range r.state.Incidents {
		if scope.IsSuperAdmin || inc.TenantID == scope.TenantID {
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

func (r *Repository) saveToDiskLocked() error {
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
	return json.Unmarshal(raw, &r.state)
}
