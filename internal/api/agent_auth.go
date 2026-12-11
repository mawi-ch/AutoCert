package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// withAgentMTLS authenticates every call to the agent listener (:8446) using the mTLS client certificate.
// The listener requests a client certificate (tls.RequireAnyClientCert); the actual check happens here
// because the trusted tenant CAs are added at runtime:
//
//  1. The certificate must chain to a tenant CA of the agent (EKU clientAuth, valid).
//  2. The SHA-256 fingerprint must exactly match the fingerprint registered when the agent was created
//     (binds certificate <-> agentID from the URL path; prevents agent A from picking up agent B's jobs).
//  3. The certificate must not be revoked.
func (p *Platform) withAgentMTLS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agentID := r.PathValue("agentID")
		ip := auth.ExtractRemoteIP(r).String()
		tenantForAudit := ""
		deny := func(reason string) {
			if p.auditUnauthAllowed("agent", ip) {
				p.Audit.Record(tenantForAudit, "agent:"+agentID, ip, "agent.auth_failed", "agent", agentID, map[string]string{"reason": reason})
			}
			// Deliberately generic response: no oracle about whether an agent ID exists.
			p.fail(w, r, http.StatusForbidden, "msg.api.agent_auth_failed")
		}

		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			deny("no client certificate")
			return
		}
		leaf := r.TLS.PeerCertificates[0]
		sum := sha256.Sum256(leaf.Raw)
		fingerprint := strings.ToUpper(hex.EncodeToString(sum[:]))

		agent, cas, revoked, err := p.Repo.LookupAgentIdentity(agentID, fingerprint)
		if err != nil {
			deny("unknown agent")
			return
		}
		tenantForAudit = agent.TenantID
		if agent.MTLSCertThumbprint == "" && agent.NextMTLSCertThumbprint == "" {
			deny("no mTLS certificate registered for this agent")
			return
		}
		activeMatch := agent.MTLSCertThumbprint != "" && subtle.ConstantTimeCompare([]byte(strings.ToUpper(agent.MTLSCertThumbprint)), []byte(fingerprint)) == 1
		nextMatch := agent.NextMTLSCertThumbprint != "" && subtle.ConstantTimeCompare([]byte(strings.ToUpper(agent.NextMTLSCertThumbprint)), []byte(fingerprint)) == 1
		if !activeMatch && !nextMatch {
			deny("fingerprint does not match the agent ID")
			return
		}
		if revoked {
			deny("client certificate revoked")
			return
		}
		if err := verifyAgentChain(leaf, r.TLS.PeerCertificates[1:], cas, time.Now()); err != nil {
			deny("chain verification failed: " + err.Error())
			return
		}
		if nextMatch && !activeMatch {
			if oldThumb, pErr := p.Repo.PromoteAgentNextThumbprint(agentID); pErr == nil && oldThumb != "" {
				super := store.AccessScope{IsSuperAdmin: true, TenantID: agent.TenantID, Actor: "agent:" + agentID}
				for _, c := range p.Repo.ListCertificates(super) {
					if c.Status != "revoked" && strings.EqualFold(c.ThumbprintSHA256, oldThumb) && p.PKI != nil {
						_, _ = p.PKI.RevokeCertificate(super, c.ID, 4) // superseded
						if p.Revocation != nil && c.IssuingCAID != "" {
							_, _ = p.Revocation.RefreshCRL(c.IssuingCAID)
						}
					}
				}
				p.Audit.Record(agent.TenantID, "agent:"+agentID, ip, "agent.mtls_rotated", "agent", agentID, map[string]string{
					"old_thumbprint": oldThumb,
					"new_thumbprint": fingerprint,
				})
				p.Repo.SyncAudit()
			}
		}
		next(w, r)
	}
}

// verifyAgentChain checks the client certificate against the tenant's CA certificates.
// Self-signed certificates from CertPEM/ChainPEM are trust anchors, all others are intermediates.
func verifyAgentChain(leaf *x509.Certificate, presented []*x509.Certificate, cas []*store.CertificateAuthority, now time.Time) error {
	roots := x509.NewCertPool()
	inters := x509.NewCertPool()
	hasRoot := false
	add := func(c *x509.Certificate) {
		if c.Subject.String() == c.Issuer.String() && c.CheckSignatureFrom(c) == nil {
			roots.AddCert(c)
			hasRoot = true
		} else {
			inters.AddCert(c)
		}
	}
	for _, ca := range cas {
		for _, blob := range []string{ca.CertPEM, ca.ChainPEM} {
			rest := []byte(blob)
			for {
				var blk *pem.Block
				blk, rest = pem.Decode(rest)
				if blk == nil {
					break
				}
				if blk.Type != "CERTIFICATE" {
					continue
				}
				if c, pErr := x509.ParseCertificate(blk.Bytes); pErr == nil {
					add(c)
				}
			}
		}
	}
	if !hasRoot {
		return errNoTrustAnchor
	}
	// Intermediates sent by the client are deliberately NOT used as a basis of trust;
	// they may only fill gaps if they lead to the chain of the known CAs anyway.
	for _, c := range presented {
		inters.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err
}

type agentAuthError string

func (e agentAuthError) Error() string { return string(e) }

const errNoTrustAnchor = agentAuthError("no trusted tenant CA available")
