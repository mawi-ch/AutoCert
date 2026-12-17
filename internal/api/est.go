package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/acmeserver"
	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// EST – Enrollment over Secure Transport (RFC 7030, clarified by RFC 8951) on the TLS enrollment listener:
// /.well-known/est/<label>/cacerts (§4.1), /simpleenroll (§4.2.1) and /simplereenroll (§4.2.2).

var estLabelRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// estCertProfiles are the certificate profiles an EST profile may issue; tls_client serves 802.1X (EAP-TLS) devices.
var estCertProfiles = []string{"tls_server", "tls_client", "tls_server_client"}

// estCertProfile treats profiles created before the field existed as tls_server.
func estCertProfile(e *store.ESTProfile) string {
	if e.CertProfile == "" {
		return "tls_server"
	}
	return e.CertProfile
}

// estMaxValidityDays follows the CA/Browser Forum limit for TLS server certificates.
const estMaxValidityDays = 397

type estProfileView struct {
	ID             string    `json:"id"`
	Label          string    `json:"label"`
	Description    string    `json:"description,omitempty"`
	IssuingCAID    string    `json:"issuing_ca_id"`
	ValidityDays   int       `json:"validity_days"`
	CertProfile    string    `json:"cert_profile"`
	AllowedDomains []string  `json:"allowed_domains"`
	CreatedAt      time.Time `json:"created_at"`
}

func estView(e *store.ESTProfile) estProfileView {
	return estProfileView{ID: e.ID, Label: e.Label, Description: e.Description, IssuingCAID: e.IssuingCAID,
		ValidityDays: e.ValidityDays, CertProfile: estCertProfile(e), AllowedDomains: e.AllowedDomains, CreatedAt: e.CreatedAt}
}

func (p *Platform) handleListESTProfiles(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	out := []estProfileView{}
	for _, e := range p.Repo.ListESTProfiles(scope) {
		out = append(out, estView(e))
	}
	writeJSON(w, http.StatusOK, out)
}

// handleCreateESTProfile creates a profile with a generated password that is shown only in this answer.
func (p *Platform) handleCreateESTProfile(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Label          string   `json:"label"`
		Description    string   `json:"description"`
		IssuingCAID    string   `json:"issuing_ca_id"`
		ValidityDays   int      `json:"validity_days"`
		CertProfile    string   `json:"cert_profile"`
		AllowedDomains []string `json:"allowed_domains"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	req.Label = strings.ToLower(strings.TrimSpace(req.Label))
	if !estLabelRe.MatchString(req.Label) {
		p.fail(w, r, http.StatusBadRequest, "msg.api.est_label_invalid")
		return
	}
	if req.ValidityDays < 1 || req.ValidityDays > estMaxValidityDays {
		p.fail(w, r, http.StatusBadRequest, "msg.api.est_validity_invalid", estMaxValidityDays)
		return
	}
	if req.CertProfile == "" {
		req.CertProfile = "tls_server"
	}
	if !slices.Contains(estCertProfiles, req.CertProfile) {
		p.fail(w, r, http.StatusBadRequest, "msg.api.est_cert_profile_invalid")
		return
	}
	req.AllowedDomains = trimNonEmpty(req.AllowedDomains)
	if len(req.AllowedDomains) == 0 {
		p.fail(w, r, http.StatusBadRequest, "msg.api.est_domains_required")
		return
	}
	for _, d := range req.AllowedDomains {
		if !acmeserver.ValidDomainPattern(d) {
			p.fail(w, r, http.StatusBadRequest, "msg.api.domain_pattern_invalid", d)
			return
		}
	}
	ca, err := p.Repo.GetCA(scope, req.IssuingCAID)
	if err != nil || ca.CAType == "root" || ca.Status != "active" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.est_ca_invalid")
		return
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	password := base64.RawURLEncoding.EncodeToString(buf)
	hash, err := acrypto.HashPassword(password)
	if err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	prof := &store.ESTProfile{TenantID: ca.TenantID, Label: req.Label, Description: strings.TrimSpace(req.Description),
		IssuingCAID: ca.ID, ValidityDays: req.ValidityDays, CertProfile: req.CertProfile, AllowedDomains: req.AllowedDomains, PasswordHash: hash}
	if err := p.Repo.SaveESTProfile(scope, prof); err != nil {
		p.failErr(w, r, http.StatusConflict, err)
		return
	}
	p.Audit.Record(prof.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "est.profile_created", "est_profile", prof.ID,
		map[string]any{"label": prof.Label, "issuing_ca_id": prof.IssuingCAID, "allowed_domains": prof.AllowedDomains})
	writeJSON(w, http.StatusCreated, map[string]any{"profile": estView(prof), "username": prof.Label, "password": password})
}

func (p *Platform) handleDeleteESTProfile(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	id := r.PathValue("id")
	if err := p.Repo.DeleteESTProfile(scope, id); err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "est.profile_deleted", "est_profile", id, nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// writeESTBody answers with base64 DER (RFC 8951 §3: base64 always, Content-Transfer-Encoding is informational).
func writeESTBody(w http.ResponseWriter, contentType string, der []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Transfer-Encoding", "base64")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, base64.StdEncoding.EncodeToString(der))
}

// handleESTCACerts serves the issuing CA chain (RFC 7030 §4.1.3); it needs no authentication (§4.1.1).
func (p *Platform) handleESTCACerts(w http.ResponseWriter, r *http.Request) {
	prof, err := p.Repo.FindESTProfileByLabel(r.PathValue("label"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ca, err := p.Repo.GetCA(store.AccessScope{TenantID: prof.TenantID, Actor: "est"}, prof.IssuingCAID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	der, err := pki.BuildPKCS7DegenerateDER(ca.CertPEM, ca.ChainPEM)
	if err != nil {
		http.Error(w, "CA certificates unavailable", http.StatusInternalServerError)
		return
	}
	writeESTBody(w, "application/pkcs7-mime", der)
}

// handleESTCSRAttrs answers /csrattrs (RFC 7030 §4.5): AutoCert prescribes no CSR attributes, so §4.5.2 allows
// 204 No Content; the profile policy is enforced at enrollment.
func (p *Platform) handleESTCSRAttrs(w http.ResponseWriter, r *http.Request) {
	if _, err := p.Repo.FindESTProfileByLabel(r.PathValue("label")); err != nil {
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleESTEnroll serves simpleenroll and simplereenroll with HTTP Basic authentication (RFC 7030 §3.2.3).
// simplereenroll also accepts the device's current certificate as TLS client authentication (§3.3.2) and then needs
// no password; without a usable certificate HTTP Basic applies. Re-enrollment must keep subject and SubjectAltName
// of the certificate being renewed (§4.2.2).
func (p *Platform) handleESTEnroll(w http.ResponseWriter, r *http.Request) {
	label := strings.ToLower(r.PathValue("label"))
	ip := auth.ExtractRemoteIP(r).String()
	guardKey := "est:" + label
	if p.Bruteforce.IsBlocked(ip, guardKey) {
		w.Header().Set("Retry-After", strconv.Itoa(max(p.Bruteforce.RetryAfter(ip, guardKey), 1)))
		http.Error(w, "too many failed attempts", http.StatusTooManyRequests)
		return
	}
	reenroll := strings.HasSuffix(r.URL.Path, "/simplereenroll")
	prof, err := p.Repo.FindESTProfileByLabel(label)
	var current *store.Certificate // the device's certificate when it authenticated with it
	if err == nil && reenroll {
		current = p.estClientCert(r, prof)
	}
	if current == nil {
		user, pass, ok := r.BasicAuth()
		if err != nil || !ok || !strings.EqualFold(user, prof.Label) || !acrypto.VerifyPassword(pass, prof.PasswordHash) {
			p.Bruteforce.RecordFailure(ip, guardKey)
			w.Header().Set("WWW-Authenticate", `Basic realm="EST", charset="UTF-8"`)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		p.Bruteforce.RecordSuccess(ip, guardKey)
	}

	// RFC 7030 §4.2.1: base64-encoded PKCS#10; line breaks are allowed.
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		http.Error(w, "unreadable request", http.StatusBadRequest)
		return
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(raw)), ""))
	if err != nil {
		http.Error(w, "request body is not base64 PKCS#10", http.StatusBadRequest)
		return
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err == nil {
		err = csr.CheckSignature()
	}
	if err != nil {
		http.Error(w, "invalid PKCS#10 request", http.StatusBadRequest)
		return
	}
	if msg := estPolicyError(csr, prof.AllowedDomains); msg != "" {
		http.Error(w, msg, http.StatusForbidden)
		return
	}
	scope := store.AccessScope{TenantID: prof.TenantID, Actor: "est:" + prof.Label}
	renewable := current != nil && estSameNames(current, csr) || current == nil && p.estHasCurrentCert(scope, prof.Label, csr)
	if reenroll && !renewable {
		http.Error(w, "no valid certificate of this profile with the same subject and names to renew", http.StatusForbidden)
		return
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	cert, err := p.PKI.SignExternalCSR(scope, prof.TenantID, prof.IssuingCAID, "", estCertProfile(prof), csrPEM, "est:"+prof.Label, "", prof.ValidityDays)
	if err != nil {
		http.Error(w, "certificate not issued: "+err.Error(), http.StatusBadRequest)
		return
	}
	p.Audit.Record(prof.TenantID, "est:"+prof.Label, ip, "est.enrolled", "certificate", cert.ID,
		map[string]any{"path": r.URL.Path, "client_certificate": current != nil, "common_name": cert.CommonName, "san_dns": cert.SANDNS, "serial": cert.SerialNumber})
	out, err := pki.BuildPKCS7DegenerateDER(cert.CertPEM, "")
	if err != nil {
		http.Error(w, "certificate encoding failed", http.StatusInternalServerError)
		return
	}
	writeESTBody(w, "application/pkcs7-mime; smime-type=certs-only", out)
}

// estPolicyError checks the requested names: DNS names only, no wildcards, each covered by the profile's domains.
func estPolicyError(csr *x509.CertificateRequest, allowed []string) string {
	if len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs) > 0 {
		return "only DNS names may be requested"
	}
	names := append([]string(nil), csr.DNSNames...)
	if cn := strings.TrimSpace(csr.Subject.CommonName); cn != "" {
		names = append(names, cn)
	}
	if len(names) == 0 {
		return "the request names no DNS name"
	}
	for _, n := range names {
		if strings.Contains(n, "*") || !acmeserver.MatchesDomainPolicy(n, allowed) {
			return "name not allowed by the EST profile: " + n
		}
	}
	return ""
}

// estHasCurrentCert reports whether the profile issued a valid, unrevoked certificate with the CSR's names
// (RFC 7030 §4.2.2).
func (p *Platform) estHasCurrentCert(scope store.AccessScope, label string, csr *x509.CertificateRequest) bool {
	now := time.Now()
	for _, c := range p.Repo.ListCertificates(scope) {
		if c.Owner == "est:"+label && c.Status != "revoked" && !now.After(c.NotAfter) && estSameNames(c, csr) {
			return true
		}
	}
	return false
}

// estSameNames compares the CSR's common name and DNS names with a certificate record (§4.2.2: identical subject
// and SubjectAltName).
func estSameNames(c *store.Certificate, csr *x509.CertificateRequest) bool {
	cn := strings.TrimSpace(csr.Subject.CommonName)
	if cn == "" && len(csr.DNSNames) > 0 {
		cn = csr.DNSNames[0] // as SignExternalCSR stores it
	}
	want := append([]string(nil), csr.DNSNames...)
	have := append([]string(nil), c.SANDNS...)
	slices.Sort(want)
	slices.Sort(have)
	return c.CommonName == cn && slices.Equal(have, want)
}

// estClientCert returns the certificate record of the TLS client certificate when it is a valid, unrevoked
// certificate this profile issued from its sub-CA; otherwise nil (HTTP Basic applies).
func (p *Platform) estClientCert(r *http.Request, prof *store.ESTProfile) *store.Certificate {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	leaf := r.TLS.PeerCertificates[0]
	ca, err := p.Repo.GetCA(store.AccessScope{TenantID: prof.TenantID, Actor: "est"}, prof.IssuingCAID)
	if err != nil {
		return nil
	}
	caCert, err := pki.ParseCertPEM(ca.CertPEM)
	now := time.Now()
	if err != nil || leaf.CheckSignatureFrom(caCert) != nil || now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil
	}
	rec, err := p.Repo.FindCertBySerial(ca.ID, strings.ToUpper(hex.EncodeToString(leaf.SerialNumber.Bytes())))
	if err != nil || rec.Owner != "est:"+prof.Label || rec.Status == "revoked" || rec.ThumbprintSHA256 != sha256Hex(leaf.Raw) {
		return nil
	}
	return rec
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}
