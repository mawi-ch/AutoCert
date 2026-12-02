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

// withAgentMTLS authentisiert jeden Aufruf des Agent-Listeners (:8446) anhand des mTLS-Client-Zertifikats.
// Der Listener fordert ein Client-Zertifikat an (tls.RequireAnyClientCert); die eigentliche Prüfung erfolgt hier,
// weil die vertrauenswürdigen Mandanten-CAs zur Laufzeit hinzukommen:
//
//  1. Das Zertifikat muss zur Kette einer Mandanten-CA des Agenten führen (EKU clientAuth, gültig).
//  2. Der SHA-256-Fingerabdruck muss exakt dem bei der Agent-Anlage registrierten Fingerabdruck entsprechen
//     (Bindung Zertifikat <-> agentID aus dem URL-Pfad; verhindert, dass Agent A die Jobs von Agent B abholt).
//  3. Das Zertifikat darf nicht widerrufen sein.
func (p *Platform) withAgentMTLS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agentID := r.PathValue("agentID")
		ip := auth.ExtractRemoteIP(r).String()
		deny := func(reason string) {
			p.Audit.Record("", "agent:"+agentID, ip, "agent.auth_failed", "agent", agentID, map[string]string{"reason": reason})
			// Bewusst generische Antwort: kein Orakel darüber, ob eine Agent-ID existiert.
			writeError(w, http.StatusForbidden, "Agent-Authentisierung fehlgeschlagen")
		}

		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			deny("kein client-zertifikat")
			return
		}
		leaf := r.TLS.PeerCertificates[0]
		sum := sha256.Sum256(leaf.Raw)
		fingerprint := strings.ToUpper(hex.EncodeToString(sum[:]))

		agent, cas, revoked, err := p.Repo.LookupAgentIdentity(agentID, fingerprint)
		if err != nil {
			deny("agent unbekannt")
			return
		}
		if agent.MTLSCertThumbprint == "" {
			deny("fuer diesen agenten ist kein mtls-zertifikat registriert")
			return
		}
		if subtle.ConstantTimeCompare([]byte(strings.ToUpper(agent.MTLSCertThumbprint)), []byte(fingerprint)) != 1 {
			deny("fingerabdruck passt nicht zur agent-id")
			return
		}
		if revoked {
			deny("client-zertifikat widerrufen")
			return
		}
		if err := verifyAgentChain(leaf, r.TLS.PeerCertificates[1:], cas, time.Now()); err != nil {
			deny("kettenpruefung fehlgeschlagen: " + err.Error())
			return
		}
		next(w, r)
	}
}

// verifyAgentChain prüft das Client-Zertifikat gegen die CA-Zertifikate des Mandanten.
// Selbstsignierte Zertifikate aus CertPEM/ChainPEM gelten als Vertrauensanker, alle anderen als Zwischenzertifikate.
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
	// Vom Client mitgesendete Zwischenzertifikate werden bewusst NICHT als Vertrauensbasis verwendet;
	// sie dürfen nur Lücken schliessen, wenn sie ohnehin zur Kette der bekannten CAs führen.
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

const errNoTrustAnchor = agentAuthError("keine vertrauenswuerdige mandanten-ca vorhanden")
