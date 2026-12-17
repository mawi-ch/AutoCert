package api

import (
	"encoding/json"

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/scheduler"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// The store structs are serialized for persistence and therefore carry sealed secrets
// (private keys, credentials, tenant DEK). REST API responses must NEVER contain these fields – otherwise
// any reader (e.g. TenantAuditor) could grab them via list endpoints; in plain-text mode (v=0) they would
// even be the keys in plain text. All scrub* functions work on copies and do not change the state.

func scrubCA(ca *store.CertificateAuthority) *store.CertificateAuthority {
	if ca == nil {
		return nil
	}
	c := *ca
	c.PrivateKeySealed = nil
	c.OCSPResponderKeySealed = nil
	return &c
}

func scrubCAs(in []*store.CertificateAuthority) []*store.CertificateAuthority {
	out := make([]*store.CertificateAuthority, 0, len(in))
	for _, ca := range in {
		out = append(out, scrubCA(ca))
	}
	return out
}

func scrubCert(cert *store.Certificate) *store.Certificate {
	if cert == nil {
		return nil
	}
	c := *cert
	c.Renewable = scheduler.Renewable(cert)
	c.NextRenewalAt = nil
	if c.Renewable && scheduler.LiveStatus(cert) {
		at := scheduler.NextRenewalAt(cert)
		c.NextRenewalAt = &at
	}
	c.PrivateKeySealed = nil
	return &c
}

func scrubCerts(in []*store.Certificate) []*store.Certificate {
	out := make([]*store.Certificate, 0, len(in))
	for _, c := range in {
		out = append(out, scrubCert(c))
	}
	return out
}

// scrubTarget removes the sealed credentials and translates the last deployment message into lang.
func scrubTarget(t *store.Target, lang i18n.Lang) *store.Target {
	if t == nil {
		return nil
	}
	c := t.Localized(lang)
	c.CredentialsSealed = nil
	return c
}

func scrubTargets(in []*store.Target, lang i18n.Lang) []*store.Target {
	out := make([]*store.Target, 0, len(in))
	for _, t := range in {
		out = append(out, scrubTarget(t, lang))
	}
	return out
}

// scrubPublisher removes the sealed credentials and secret config fields and translates the last message into lang.
func scrubPublisher(p *store.CRLPublisher, lang i18n.Lang) *store.CRLPublisher {
	if p == nil {
		return nil
	}
	c := *p.Localized(lang)
	c.CredentialsSealed = nil
	if len(c.ConfigJSON) > 0 {
		var m map[string]any
		if err := json.Unmarshal(c.ConfigJSON, &m); err == nil && m != nil {
			changed := false
			for _, k := range []string{"hmac_secret", "bearer_or_sas_token", "bind_password", "ssh_private_key", "password", "token", "secret"} {
				if _, ok := m[k]; ok {
					delete(m, k)
					changed = true
				}
			}
			if changed {
				if clean, err := json.Marshal(m); err == nil {
					c.ConfigJSON = clean
				}
			}
		}
	}
	return &c
}

func scrubPublishers(in []*store.CRLPublisher, lang i18n.Lang) []*store.CRLPublisher {
	out := make([]*store.CRLPublisher, 0, len(in))
	for _, p := range in {
		out = append(out, scrubPublisher(p, lang))
	}
	return out
}

func scrubAgents(in []*store.Agent) []*store.Agent {
	out := make([]*store.Agent, 0, len(in))
	for _, a := range in {
		c := *a
		c.EnrollmentTokenHash = ""
		out = append(out, &c)
	}
	return out
}

// scrubTenant removes the (wrapped) tenant DEK. The GUI only needs to know whether the tenant
// is encrypted (wrapped_dek.v), so the version number is kept – without key material.
func scrubTenant(t *store.Tenant) *store.Tenant {
	if t == nil {
		return nil
	}
	c := *t
	if t.WrappedDEK != nil {
		c.WrappedDEK = &acrypto.SealedBlob{Version: t.WrappedDEK.Version}
	}
	return &c
}

func scrubTenants(in []*store.Tenant) []*store.Tenant {
	out := make([]*store.Tenant, 0, len(in))
	for _, t := range in {
		out = append(out, scrubTenant(t))
	}
	return out
}
