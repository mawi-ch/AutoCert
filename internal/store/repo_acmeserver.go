package store

import (
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

// SaveACMEServerAccount stores a client account of the internal ACME server (survives restarts).
func (r *Repository) SaveACMEServerAccount(scope AccessScope, a *ACMEServerAccount) error {
	if err := AssertScope(scope, a.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	cp := *a
	r.state.ACMEServerAccounts[a.ID] = &cp
	return r.persistLocked()
}

// FindACMEServerAccount returns an account by ID; the ACME server checks directory and signature itself
// (like FindEABByKID without a tenant scope, because ACME requests are not signed in).
func (r *Repository) FindACMEServerAccount(id string) (*ACMEServerAccount, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if a, ok := r.state.ACMEServerAccounts[id]; ok {
		cp := *a
		return &cp, nil
	}
	return nil, i18n.New("msg.store.acme_account_not_found")
}

// FindACMEServerAccountByKey returns the account of a key under a directory (RFC 8555 §7.3.1).
func (r *Repository) FindACMEServerAccountByKey(caSlug, thumbprint string) (*ACMEServerAccount, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, a := range r.state.ACMEServerAccounts {
		if a.CASlug == caSlug && a.Thumbprint == thumbprint {
			cp := *a
			return &cp, true
		}
	}
	return nil, false
}
