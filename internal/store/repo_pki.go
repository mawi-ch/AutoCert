package store

import (
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

func (r *Repository) SaveCA(scope AccessScope, ca *CertificateAuthority) error {
	if err := AssertScope(scope, ca.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if ca.ID == "" {
		ca.ID = NewUUID()
		ca.CreatedAt = time.Now().UTC()
	} else if prev, exists := r.state.CAs[ca.ID]; exists {
		if err := AssertScope(scope, prev.TenantID); err != nil {
			return err
		}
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
		return nil, i18n.New("msg.store.ca_not_found")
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
	return nil, i18n.New("msg.store.ca_not_found")
}

// NextCRLNumber increments the persisted CRL number of the CA and returns the new number
// (RFC 5280 §5.2.3: strictly monotonically increasing, one value per issued CRL).
func (r *Repository) NextCRLNumber(caID string) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ca, ok := r.state.CAs[caID]
	if !ok {
		return 0, i18n.New("msg.store.ca_not_found")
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
	} else if prev, exists := r.state.Certificates[cert.ID]; exists {
		if err := AssertScope(scope, prev.TenantID); err != nil {
			return err
		}
	}
	cp := *cert
	r.state.Certificates[cert.ID] = &cp
	if cp.IssuingCAID != "" && cp.SerialNumber != "" {
		if r.serialIndex == nil {
			r.serialIndex = make(map[string]string)
		}
		r.serialIndex[cp.IssuingCAID+"|"+cp.SerialNumber] = cp.ID
	}
	return r.persistLocked()
}

// UpdateCertificateMetadata changes descriptive fields under the lock so parallel renewals are not overwritten; nil pointers
// keep the current value. A fallback ACME account must
// belong to the certificate's tenant and differ from its issuing account; "" clears it.
func (r *Repository) UpdateCertificateMetadata(scope AccessScope, certID, owner, notes string, renewBeforeDays *int, fallbackACMEAccountID *string) (*Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.state.Certificates[certID]
	if !ok {
		return nil, i18n.New("msg.store.cert_not_found")
	}
	if err := AssertScope(scope, c.TenantID); err != nil {
		return nil, err
	}
	if fb := fallbackACMEAccountID; fb != nil && *fb != "" {
		acc, ok := r.state.ACMEAccounts[*fb]
		if c.SourceType != "public_acme" || !ok || acc.TenantID != c.TenantID || *fb == c.ACMEAccountID {
			return nil, i18n.New("msg.store.fallback_account_invalid")
		}
	}
	c.Owner, c.Notes = owner, notes
	if renewBeforeDays != nil {
		c.RenewBeforeDays = *renewBeforeDays
	}
	if fallbackACMEAccountID != nil {
		c.FallbackACMEAccountID = *fallbackACMEAccountID
	}
	if err := r.persistLocked(); err != nil {
		return nil, err
	}
	cp := *c
	return &cp, nil
}

func (r *Repository) GetCertificate(scope AccessScope, certID string) (*Certificate, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.state.Certificates[certID]
	if !ok {
		return nil, i18n.New("msg.store.cert_not_found")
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
	if r.serialIndex != nil {
		if certID, ok := r.serialIndex[caID+"|"+serialHex]; ok {
			if c, exists := r.state.Certificates[certID]; exists && c.IssuingCAID == caID && c.SerialNumber == serialHex {
				cp := *c
				return &cp, nil
			}
		}
		return nil, i18n.New("msg.store.serial_unknown")
	}
	for _, c := range r.state.Certificates {
		if c.IssuingCAID == caID && c.SerialNumber == serialHex {
			cp := *c
			return &cp, nil
		}
	}
	return nil, i18n.New("msg.store.serial_unknown")
}

// --- DNS Providers, ACME Accounts & EAB Tokens ---

func (r *Repository) SavePublisher(scope AccessScope, pub *CRLPublisher) error {
	if err := AssertScope(scope, pub.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if pub.ID == "" {
		pub.ID = NewUUID()
	}
	if pub.CreatedAt.IsZero() {
		pub.CreatedAt = time.Now().UTC()
	}
	if prev, exists := r.state.Publishers[pub.ID]; exists {
		if err := AssertScope(scope, prev.TenantID); err != nil {
			return err
		}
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
		return nil, i18n.New("msg.store.publisher_not_found")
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
		return i18n.New("msg.store.publisher_not_found")
	}
	if err := AssertScope(scope, p.TenantID); err != nil {
		return err
	}
	delete(r.state.Publishers, id)
	return r.persistLocked()
}
