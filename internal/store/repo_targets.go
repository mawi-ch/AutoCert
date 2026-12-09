package store

import (
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

func (r *Repository) SaveTarget(scope AccessScope, t *Target) error {
	if err := AssertScope(scope, t.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if t.ID == "" {
		t.ID = NewUUID()
		t.CreatedAt = time.Now().UTC()
	} else if prev, exists := r.state.Targets[t.ID]; exists {
		if err := AssertScope(scope, prev.TenantID); err != nil {
			return err
		}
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
		return nil, i18n.New("msg.store.target_not_found")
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
		return i18n.New("msg.store.target_not_found")
	}
	if err := AssertScope(scope, t.TenantID); err != nil {
		return err
	}
	delete(r.state.Targets, id)
	return r.persistLocked()
}
