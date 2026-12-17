package store

import (
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

// SaveESTProfile creates or updates an EST profile; the label is unique across all tenants because it is the URL.
func (r *Repository) SaveESTProfile(scope AccessScope, p *ESTProfile) error {
	if err := AssertScope(scope, p.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, other := range r.state.ESTProfiles {
		if other.ID != p.ID && strings.EqualFold(other.Label, p.Label) {
			return i18n.New("msg.store.est_label_taken", p.Label)
		}
	}
	if p.ID == "" {
		p.ID = NewUUID()
		p.CreatedAt = time.Now().UTC()
	} else if prev, ok := r.state.ESTProfiles[p.ID]; ok {
		if err := AssertScope(scope, prev.TenantID); err != nil {
			return err
		}
	}
	cp := *p
	cp.AllowedDomains = append([]string(nil), p.AllowedDomains...)
	r.state.ESTProfiles[p.ID] = &cp
	return r.persistLocked()
}

func (r *Repository) ListESTProfiles(scope AccessScope) []*ESTProfile {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*ESTProfile, 0)
	for _, p := range r.state.ESTProfiles {
		if matchesTenantFilter(scope, p.TenantID) {
			cp := *p
			out = append(out, &cp)
		}
	}
	return out
}

func (r *Repository) DeleteESTProfile(scope AccessScope, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.state.ESTProfiles[id]
	if !ok {
		return i18n.New("msg.store.est_not_found")
	}
	if err := AssertScope(scope, p.TenantID); err != nil {
		return err
	}
	delete(r.state.ESTProfiles, id)
	return r.persistLocked()
}

// FindESTProfileByLabel resolves the unauthenticated EST URL label; the caller authenticates before using it.
func (r *Repository) FindESTProfileByLabel(label string) (*ESTProfile, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.state.ESTProfiles {
		if strings.EqualFold(p.Label, label) {
			cp := *p
			return &cp, nil
		}
	}
	return nil, i18n.New("msg.store.est_not_found")
}
