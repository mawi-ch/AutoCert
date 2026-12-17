package store

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

// Module is an installed declarative module (target system or DNS provider), global for all tenants.
// Manifest is the most recently installed version; ActiveManifest the one approved by the superadmin that actually
// runs (nil = inactive). A new version only takes effect after a new approval.
type Module struct {
	ID             string        `json:"id"`
	Kind           string        `json:"kind"`
	Version        string        `json:"version"`
	Name           string        `json:"name"`
	Publisher      string        `json:"publisher"`
	Manifest       ManifestBytes `json:"manifest"`
	Signature      string        `json:"signature,omitempty"`
	Readme         string        `json:"readme,omitempty"`
	Source         string        `json:"source"`
	InstalledBy    string        `json:"installed_by"`
	InstalledAt    time.Time     `json:"installed_at"`
	ActiveManifest ManifestBytes `json:"active_manifest,omitempty"`
	ActiveVersion  string        `json:"active_version,omitempty"`
	ActivatedBy    string        `json:"activated_by,omitempty"`
	ActivatedAt    *time.Time    `json:"activated_at,omitempty"`
}

// ManifestBytes keeps module.json byte for byte: the module signature covers the exact bytes. It is stored as a JSON
// string; a json.RawMessage would be re-formatted (compacted) on every save and fail verification after a restart.
// Older states hold the manifest as a JSON object: it is read as is (see repairManifestBytes in internal/api).
type ManifestBytes []byte

func (b ManifestBytes) MarshalJSON() ([]byte, error) {
	if b == nil {
		return []byte("null"), nil
	}
	return json.Marshal(string(b))
}

func (b *ManifestBytes) UnmarshalJSON(data []byte) error {
	switch {
	case string(data) == "null":
		*b = nil
	case len(data) > 0 && data[0] == '"':
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		*b = ManifestBytes(s)
	default:
		*b = append(ManifestBytes(nil), data...)
	}
	return nil
}

// TrustedModuleKey is an Ed25519 key of a module publisher that the superadmin trusts.
type TrustedModuleKey struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	PublicKeyHex string    `json:"public_key_hex"`
	AddedBy      string    `json:"added_by"`
	AddedAt      time.Time `json:"added_at"`
}

func cloneModule(m *Module) *Module {
	cp := *m
	return &cp
}

// ListModules returns all installed modules (superadmin only).
func (r *Repository) ListModules(scope AccessScope) ([]*Module, error) {
	if !scope.IsSuperAdmin {
		return nil, ErrTenantAccessDenied
	}
	return r.ActiveAndInstalledModules(), nil
}

// ActiveAndInstalledModules returns all modules without a permission check – only for startup (filling the registry).
func (r *Repository) ActiveAndInstalledModules() []*Module {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Module, 0, len(r.state.Modules))
	for _, m := range r.state.Modules {
		out = append(out, cloneModule(m))
	}
	slices.SortFunc(out, func(a, b *Module) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func (r *Repository) GetModule(scope AccessScope, id string) (*Module, error) {
	if !scope.IsSuperAdmin {
		return nil, ErrTenantAccessDenied
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.state.Modules[id]
	if !ok {
		return nil, i18n.New("msg.store.module_not_found")
	}
	return cloneModule(m), nil
}

func (r *Repository) SaveModule(scope AccessScope, m *Module) error {
	if !scope.IsSuperAdmin {
		return ErrTenantAccessDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state.Modules[m.ID] = cloneModule(m)
	return r.persistLocked()
}

func (r *Repository) DeleteModule(scope AccessScope, id string) error {
	if !scope.IsSuperAdmin {
		return ErrTenantAccessDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.state.Modules, id)
	return r.persistLocked()
}

// ModuleUsage counts targets and DNS providers of all tenants that use the code (module:<id>).
func (r *Repository) ModuleUsage(code string) int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	n := 0
	for _, t := range r.state.Targets {
		if t.ConnectorType == code {
			n++
		}
	}
	for _, d := range r.state.DNSProviders {
		if d.ProviderCode == code {
			n++
		}
	}
	return n
}

func (r *Repository) ListTrustedModuleKeys() []*TrustedModuleKey {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*TrustedModuleKey, 0, len(r.state.TrustedModuleKeys))
	for _, k := range r.state.TrustedModuleKeys {
		cp := *k
		out = append(out, &cp)
	}
	slices.SortFunc(out, func(a, b *TrustedModuleKey) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func (r *Repository) SaveTrustedModuleKey(scope AccessScope, k *TrustedModuleKey) error {
	if !scope.IsSuperAdmin {
		return ErrTenantAccessDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := *k
	r.state.TrustedModuleKeys[k.ID] = &cp
	return r.persistLocked()
}

func (r *Repository) DeleteTrustedModuleKey(scope AccessScope, id string) error {
	if !scope.IsSuperAdmin {
		return ErrTenantAccessDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.state.TrustedModuleKeys[id]; !ok {
		return i18n.New("msg.store.module_key_not_found")
	}
	delete(r.state.TrustedModuleKeys, id)
	return r.persistLocked()
}

// ModuleCatalogURL returns the configured catalog address ("" = default).
func (r *Repository) ModuleCatalogURL() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.state.ModuleCatalogURL
}

// SetModuleCatalogURL stores the catalog address ("" = default).
func (r *Repository) SetModuleCatalogURL(scope AccessScope, u string) error {
	if !scope.IsSuperAdmin {
		return ErrTenantAccessDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state.ModuleCatalogURL = u
	return r.persistLocked()
}

// LegacyTypeChange records a target or DNS provider that was switched from a removed built-in type to a module.
type LegacyTypeChange struct {
	TenantID string
	Kind     string // target | dns_provider
	ID       string
	Name     string
	From     string
	To       string
	// CredentialsError is set when renaming credential fields failed; the type is switched anyway.
	CredentialsError string
}

// MigrateLegacyTypes switches targets and DNS providers of removed built-in types to module codes (startup only).
// dnsRenames maps an old DNS provider code to credential field renames (old -> new); those credentials are opened
// and sealed again with the tenant key.
func (r *Repository) MigrateLegacyTypes(targets, dns map[string]string, dnsRenames map[string]map[string]string) ([]LegacyTypeChange, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []LegacyTypeChange
	for _, t := range r.state.Targets {
		if to, ok := targets[t.ConnectorType]; ok {
			out = append(out, LegacyTypeChange{TenantID: t.TenantID, Kind: "target", ID: t.ID, Name: t.Name, From: t.ConnectorType, To: to})
			t.ConnectorType = to
		}
	}
	for _, d := range r.state.DNSProviders {
		to, ok := dns[d.ProviderCode]
		if !ok {
			continue
		}
		ch := LegacyTypeChange{TenantID: d.TenantID, Kind: "dns_provider", ID: d.ID, Name: d.Name, From: d.ProviderCode, To: to}
		if ren := dnsRenames[d.ProviderCode]; len(ren) > 0 && d.CredentialsSealed != nil {
			if err := r.renameCredentialFieldsLocked(d, ren); err != nil {
				ch.CredentialsError = err.Error()
			}
		}
		d.ProviderCode = to
		out = append(out, ch)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, r.persistLocked()
}

func (r *Repository) renameCredentialFieldsLocked(d *DNSProvider, ren map[string]string) error {
	tenant, ok := r.state.Tenants[d.TenantID]
	if !ok || r.vault == nil {
		return i18n.New("msg.store.tenant_not_found")
	}
	plain, err := r.vault.OpenTenantSecret(tenant.ID, tenant.WrappedDEK, "dns_creds", d.ID, d.CredentialsSealed)
	if err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(plain, &fields); err != nil {
		return err
	}
	for from, to := range ren {
		if v, ok := fields[from]; ok {
			if _, exists := fields[to]; !exists {
				fields[to] = v
			}
			delete(fields, from)
		}
	}
	b, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	sealed, err := r.vault.SealTenantSecret(tenant.ID, tenant.WrappedDEK, "dns_creds", d.ID, b)
	if err != nil {
		return err
	}
	d.CredentialsSealed = sealed
	return nil
}
