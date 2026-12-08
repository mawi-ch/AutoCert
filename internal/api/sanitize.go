package api

import (
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/scheduler"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// Die Store-Strukturen werden für die Persistenz serialisiert und tragen daher versiegelte Geheimnisse
// (Private Keys, Zugangsdaten, Tenant-DEK). Antworten der REST-API dürfen diese Felder NIE enthalten – sonst
// kann jeder Leser (z. B. TenantAuditor) sie über Listen-Endpunkte abgreifen; im Klartext-Modus (v=0) wären es
// sogar die Schlüssel im Klartext. Alle scrub*-Funktionen arbeiten auf Kopien und verändern den Zustand nicht.

func scrubCA(ca *store.CertificateAuthority) *store.CertificateAuthority {
	if ca == nil {
		return nil
	}
	c := *ca
	c.PrivateKeySealed = nil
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

func scrubTarget(t *store.Target) *store.Target {
	if t == nil {
		return nil
	}
	c := *t
	c.CredentialsSealed = nil
	return &c
}

func scrubTargets(in []*store.Target) []*store.Target {
	out := make([]*store.Target, 0, len(in))
	for _, t := range in {
		out = append(out, scrubTarget(t))
	}
	return out
}

func scrubPublisher(p *store.CRLPublisher) *store.CRLPublisher {
	if p == nil {
		return nil
	}
	c := *p
	c.CredentialsSealed = nil
	return &c
}

func scrubPublishers(in []*store.CRLPublisher) []*store.CRLPublisher {
	out := make([]*store.CRLPublisher, 0, len(in))
	for _, p := range in {
		out = append(out, scrubPublisher(p))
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

// scrubTenant entfernt den (gewrappten) Tenant-DEK. Die GUI benötigt nur die Information, ob der Mandant
// verschlüsselt ist (wrapped_dek.v), daher bleibt die Versionsnummer erhalten – ohne Schlüsselmaterial.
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
