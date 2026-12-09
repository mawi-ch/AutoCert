package api

import (
	"net/http"
	"time"

	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// handleInspectCertificate liefert Details, Kette und Prüfungen eines Zertifikats; nie den Schlüssel selbst.
// ?online=1 lädt zusätzlich die CRL – nur mit monitoring:probe, weil der Server dabei die URL aus dem Zertifikat abruft.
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
				in.KeyPEM = []byte{} // vorhanden, aber nicht lesbar: Prüfung schlägt fehl statt "extern"
			}
		}
	}
	res, err := inspectCertificate(in)
	if err != nil {
		p.failErr(w, r, http.StatusUnprocessableEntity, err)
		return
	}
	if r.URL.Query().Get("online") == "1" && claims.HasPermission(scope.TenantID, auth.PermProbe) {
		res.Checks = append(res.Checks, checkCRLOnline(r.Context(), &http.Client{Timeout: 6 * time.Second}, res))
	}
	writeJSON(w, http.StatusOK, res)
}
