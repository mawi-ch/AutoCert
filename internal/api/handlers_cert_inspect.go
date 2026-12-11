package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/netguard"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// handleInspectCertificate returns details, chain and checks of a certificate; never the key itself.
// ?online=1 also fetches the CRL – only with monitoring:probe, because the server then fetches the URL from the certificate.
func (p *Platform) handleInspectCertificate(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	cert, err := p.Repo.GetCertificate(scope, r.PathValue("id"))
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	in := inspectInput{
		CertPEM: cert.CertPEM, ChainPEM: cert.ChainPEM,
		UseSystemRoots: cert.SourceType != "internal_ca",
		Internal:       cert.SourceType == "internal_ca",
		Revoked:        cert.Status == "revoked",
		Now:            time.Now().UTC(),
	}
	for _, ca := range p.Repo.ListCAs(scope) {
		in.TenantCAPEMs = append(in.TenantCAPEMs, ca.CertPEM, ca.ChainPEM)
	}
	if cert.PrivateKeySealed != nil {
		if tenant, tErr := p.Repo.GetTenant(scope, cert.TenantID); tErr == nil {
			if keyPEM, kErr := p.Vault.OpenTenantSecret(cert.TenantID, tenant.WrappedDEK, "cert_key", cert.ID, cert.PrivateKeySealed); kErr == nil {
				in.KeyPEM = keyPEM
				defer acrypto.ZeroBytes(keyPEM)
			} else {
				in.KeyPEM = []byte{} // present but not readable: the check fails instead of "external"
			}
		}
	}
	res, err := inspectCertificate(in)
	if err != nil {
		p.failErr(w, r, http.StatusUnprocessableEntity, err)
		return
	}
	if r.URL.Query().Get("online") == "1" && claims.HasPermission(scope.TenantID, auth.PermProbe) {
		crlClient := &http.Client{
			Timeout: 6 * time.Second,
			Transport: &http.Transport{
				DialContext: netguard.Dialer(5*time.Second, netguard.Options{BlockLoopback: true}).DialContext,
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
					return errors.New("CRL redirect blocked")
				}
				return nil
			},
		}
		res.Checks = append(res.Checks, checkCRLOnline(r.Context(), crlClient, res), checkOCSPOnline(r.Context(), crlClient, res))
	}
	writeJSON(w, http.StatusOK, res)
}

// handleInspectCA returns full X.509 details, chain and checks of an internal or external CA certificate.
func (p *Platform) handleInspectCA(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	ca, err := p.Repo.GetCA(scope, r.PathValue("id"))
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	if ca.CertPEM == "" {
		p.fail(w, r, http.StatusUnprocessableEntity, "msg.api.csr_required")
		return
	}
	in := inspectInput{
		CertPEM:  ca.CertPEM,
		ChainPEM: ca.ChainPEM,
		Internal: true,
		Revoked:  ca.Status == "revoked",
		Now:      time.Now().UTC(),
	}
	for _, other := range p.Repo.ListCAs(scope) {
		in.TenantCAPEMs = append(in.TenantCAPEMs, other.CertPEM, other.ChainPEM)
	}
	res, err := inspectCertificate(in)
	if err != nil {
		p.failErr(w, r, http.StatusUnprocessableEntity, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
