package store

import (
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

// CreateTenant creates an isolated tenant including the tenant DEK.
func (r *Repository) CreateTenant(scope AccessScope, slug, name, email string) (*Tenant, error) {
	if !scope.IsSuperAdmin {
		return nil, ErrTenantAccessDenied
	}
	cleanSlug := NormalizeSlug(slug)
	if !validSlugRegex.MatchString(cleanSlug) {
		return nil, i18n.New("msg.store.tenant_slug_invalid")
	}
	name = strings.TrimSpace(name)
	email = strings.TrimSpace(email)
	if name == "" || email == "" {
		return nil, i18n.New("msg.store.tenant_fields_required")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	for _, existing := range r.state.Tenants {
		if existing.Slug == cleanSlug {
			return nil, i18n.New("msg.store.tenant_slug_exists", cleanSlug)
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
	cp := *t
	return &cp, r.persistLocked()
}

func (r *Repository) GetTenant(scope AccessScope, tenantID string) (*Tenant, error) {
	if err := AssertScope(scope, tenantID); err != nil {
		return nil, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.state.Tenants[tenantID]
	if !ok {
		return nil, i18n.New("msg.store.tenant_not_found")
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
	return nil, i18n.New("msg.store.tenant_not_found")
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
