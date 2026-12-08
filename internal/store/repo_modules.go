package store

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

// Module ist ein installiertes deklaratives Modul (Zielsystem oder DNS-Provider), global für alle Mandanten.
// Manifest ist die zuletzt installierte Fassung; ActiveManifest die vom Superadmin freigegebene, die tatsächlich
// läuft (nil = inaktiv). Eine neue Version wirkt erst nach erneuter Freigabe.
type Module struct {
	ID             string          `json:"id"`
	Kind           string          `json:"kind"`
	Version        string          `json:"version"`
	Name           string          `json:"name"`
	Publisher      string          `json:"publisher"`
	Manifest       json.RawMessage `json:"manifest"`
	Signature      string          `json:"signature,omitempty"`
	Readme         string          `json:"readme,omitempty"`
	Source         string          `json:"source"`
	InstalledBy    string          `json:"installed_by"`
	InstalledAt    time.Time       `json:"installed_at"`
	ActiveManifest json.RawMessage `json:"active_manifest,omitempty"`
	ActiveVersion  string          `json:"active_version,omitempty"`
	ActivatedBy    string          `json:"activated_by,omitempty"`
	ActivatedAt    *time.Time      `json:"activated_at,omitempty"`
}

// TrustedModuleKey ist ein Ed25519-Schlüssel eines Modul-Herausgebers, dem der Superadmin vertraut.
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

// ListModules liefert alle installierten Module (nur Superadmin).
func (r *Repository) ListModules(scope AccessScope) ([]*Module, error) {
	if !scope.IsSuperAdmin {
		return nil, ErrTenantAccessDenied
	}
	return r.ActiveAndInstalledModules(), nil
}

// ActiveAndInstalledModules liefert alle Module ohne Berechtigungsprüfung – nur für den Start (Registry füllen).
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

// ModuleUsage zählt Ziele und DNS-Provider aller Mandanten, die den Code (module:<id>) verwenden.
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
