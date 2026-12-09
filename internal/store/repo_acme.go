package store

import (
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

func (r *Repository) SaveDNSProvider(scope AccessScope, p *DNSProvider) error {
	if err := AssertScope(scope, p.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if p.ID == "" {
		p.ID = NewUUID()
		p.CreatedAt = time.Now().UTC()
	} else if prev, exists := r.state.DNSProviders[p.ID]; exists {
		if err := AssertScope(scope, prev.TenantID); err != nil {
			return err
		}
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
		return nil, i18n.New("msg.store.dns_provider_not_found")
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
		return i18n.New("msg.store.dns_provider_not_found")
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
	} else if prev, exists := r.state.ACMEAccounts[acc.ID]; exists {
		if err := AssertScope(scope, prev.TenantID); err != nil {
			return err
		}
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
		return nil, i18n.New("msg.store.acme_account_not_found")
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
		return i18n.New("msg.store.acme_account_not_found")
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
	} else if prev, exists := r.state.EABTokens[tok.ID]; exists {
		if err := AssertScope(scope, prev.TenantID); err != nil {
			return err
		}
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
	return nil, i18n.New("msg.store.eab_not_found_or_revoked")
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
		return i18n.New("msg.store.eab_not_found")
	}
	if err := AssertScope(scope, t.TenantID); err != nil {
		return err
	}
	t.Revoked = true
	return r.persistLocked()
}

// --- CRL Publishers, Targets, Agents, Jobs, Endpoints & Incidents ---
