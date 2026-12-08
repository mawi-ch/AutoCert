package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func (p *Platform) handleListCAs(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	writeJSON(w, http.StatusOK, scrubCAs(p.Repo.ListCAs(scope)))
}

func (p *Platform) handleCreateRootCA(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	if !p.Repo.IsInternalPKIEnabled() {
		p.fail(w, r, http.StatusServiceUnavailable, "msg.api.pki_module_disabled")
		return
	}
	var req struct {
		Slug           string `json:"slug"`
		CommonName     string `json:"common_name"`
		Organization   string `json:"organization"`
		OrgUnit        string `json:"org_unit"`
		Country        string `json:"country"`
		Locality       string `json:"locality"`
		KeyAlgorithm   string `json:"key_algorithm"`
		RootPassphrase string `json:"root_passphrase"`
		ValidityYears  int    `json:"validity_years"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	ca, err := p.PKI.CreateRootCAWithOptions(scope, scope.TenantID, req.Slug, req.CommonName, req.Organization, req.KeyAlgorithm, req.RootPassphrase, req.ValidityYears, pki.CASubjectOptions{
		Country:  req.Country,
		OrgUnit:  req.OrgUnit,
		Locality: req.Locality,
	})
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "pki.root_created", "ca", ca.ID, map[string]string{"cn": ca.CommonName})
	writeJSON(w, http.StatusCreated, scrubCA(ca))
}

func (p *Platform) handleCreateSubCA(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	if !p.Repo.IsInternalPKIEnabled() {
		p.fail(w, r, http.StatusServiceUnavailable, "msg.api.pki_module_disabled")
		return
	}
	var req struct {
		RootCAID         string   `json:"root_ca_id"`
		RootPassphrase   string   `json:"root_passphrase"`
		Slug             string   `json:"slug"`
		CommonName       string   `json:"common_name"`
		Organization     string   `json:"organization"`
		OrgUnit          string   `json:"org_unit"`
		Country          string   `json:"country"`
		Locality         string   `json:"locality"`
		KeyAlgorithm     string   `json:"key_algorithm"`
		ValidityYears    int      `json:"validity_years"`
		PermittedDomains []string `json:"permitted_domains"`
		CustomCRLURLs    []string `json:"custom_crl_urls"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	opts := pki.CASubjectOptions{
		Country:       req.Country,
		OrgUnit:       req.OrgUnit,
		Locality:      req.Locality,
		CustomCRLURLs: req.CustomCRLURLs,
	}
	var (
		ca  *store.CertificateAuthority
		err error
	)
	if strings.TrimSpace(req.RootCAID) == "" {
		ca, err = p.PKI.CreateExternalSubCACSRWithOptions(scope, scope.TenantID, req.Slug, req.CommonName, req.Organization, req.KeyAlgorithm, opts)
	} else {
		ca, err = p.PKI.CreateIssuingSubCAWithOptions(scope, scope.TenantID, req.RootCAID, req.RootPassphrase, req.Slug, req.CommonName, req.Organization, req.KeyAlgorithm, req.ValidityYears, req.PermittedDomains, opts)
	}
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "pki.subca_created", "ca", ca.ID, map[string]string{"slug": ca.Slug, "type": ca.CAType})
	writeJSON(w, http.StatusCreated, scrubCA(ca))
}

func (p *Platform) handleUpdateCACRLURLs(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	id := r.PathValue("id")
	ca, err := p.Repo.GetCA(scope, id)
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	var req struct {
		CustomCRLURLs []string `json:"custom_crl_urls"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	cleaned := trimNonEmpty(req.CustomCRLURLs)
	// Die URLs landen in jedem neuen Zertifikat (CDP) – nur absolute http(s)/ldap-URLs, begrenzt.
	if len(cleaned) > 10 {
		p.fail(w, r, http.StatusBadRequest, "msg.api.crl_urls_invalid")
		return
	}
	for _, u := range cleaned {
		parsed, err := url.Parse(u)
		web := parsed != nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != ""
		if err != nil || len(u) > 512 || !(web || parsed.Scheme == "ldap") { // AD-CDP: ldap:///CN=… ohne Host
			p.fail(w, r, http.StatusBadRequest, "msg.api.crl_urls_invalid")
			return
		}
	}
	ca.CustomCRLURLs = cleaned
	if err := p.Repo.SaveCA(scope, ca); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "pki.ca_crl_urls_updated", "ca", ca.ID, map[string]any{"custom_crl_urls": cleaned})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, scrubCA(ca))
}

func (p *Platform) handleListCerts(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	writeJSON(w, http.StatusOK, scrubCerts(p.Repo.ListCertificates(scope)))
}

func (p *Platform) handleIssueInternalCert(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	if !p.Repo.IsInternalPKIEnabled() {
		p.fail(w, r, http.StatusServiceUnavailable, "msg.api.pki_module_disabled")
		return
	}
	var req struct {
		Name            string   `json:"name"`
		SubCAID         string   `json:"sub_ca_id"`
		Profile         string   `json:"profile"`
		CommonName      string   `json:"common_name"`
		SANDNS          []string `json:"san_dns"`
		SANIPs          []string `json:"san_ips"`
		SANEmails       []string `json:"san_emails"`
		SubjectOrg      string   `json:"subject_org"`
		SubjectOU       string   `json:"subject_ou"`
		SubjectCountry  string   `json:"subject_country"`
		SubjectLocality string   `json:"subject_locality"`
		Owner           string   `json:"owner"`
		Notes           string   `json:"notes"`
		KeyAlgorithm    string   `json:"key_algorithm"`
		ValidityDays    int      `json:"validity_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	cert, err := p.PKI.IssueCertificateWithOptions(scope, scope.TenantID, req.SubCAID, pki.IssueCertOptions{
		Name:            req.Name,
		Profile:         req.Profile,
		CommonName:      req.CommonName,
		SANDNS:          req.SANDNS,
		SANIPs:          req.SANIPs,
		SANEmails:       req.SANEmails,
		SubjectOrg:      req.SubjectOrg,
		SubjectOU:       req.SubjectOU,
		SubjectCountry:  req.SubjectCountry,
		SubjectLocality: req.SubjectLocality,
		Owner:           req.Owner,
		Notes:           req.Notes,
		KeyAlgorithm:    req.KeyAlgorithm,
		ValidityDays:    req.ValidityDays,
	})
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "cert.issued", "certificate", cert.ID, map[string]string{"cn": cert.CommonName, "profile": cert.Profile})
	writeJSON(w, http.StatusCreated, scrubCert(cert))
}

func (p *Platform) handleRevokeCert(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	certID := r.PathValue("id")
	var req struct {
		Reason int `json:"reason"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	cert, err := p.PKI.RevokeCertificate(scope, certID, req.Reason)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	// Sofort neue CRL generieren und an alle konfigurierten Drittsysteme (SFTP/S3/SMB/AD-CDP/Webhook) pushen!
	if cert.IssuingCAID != "" {
		if bundle, gErr := p.Revocation.RefreshCRL(cert.IssuingCAID); gErr == nil {
			_ = p.Publishers.PublishAll(r.Context(), scope, cert.IssuingCAID, bundle)
		}
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "cert.revoked", "certificate", cert.ID, map[string]any{"serial": cert.SerialNumber, "reason": req.Reason})
	writeJSON(w, http.StatusOK, scrubCert(cert))
}
