package api

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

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
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	if p.failInvalid(w, r,
		p.validateCASubject(req.Slug, req.CommonName, req.Organization, req.OrgUnit, req.Country, req.Locality, req.KeyAlgorithm, true),
		validateRange("validity_years", req.ValidityYears, 1, 30)) {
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
		RootCAID            string   `json:"root_ca_id"`
		RootPassphrase      string   `json:"root_passphrase"`
		Slug                string   `json:"slug"`
		CommonName          string   `json:"common_name"`
		Organization        string   `json:"organization"`
		OrgUnit             string   `json:"org_unit"`
		Country             string   `json:"country"`
		Locality            string   `json:"locality"`
		KeyAlgorithm        string   `json:"key_algorithm"`
		ValidityYears       int      `json:"validity_years"`
		Purpose             string   `json:"purpose"`
		PermittedDomains    []string `json:"permitted_domains"`
		ExcludedDomains     []string `json:"excluded_domains"`
		PermittedIPRanges   []string `json:"permitted_ip_ranges"`
		ExcludedIPRanges    []string `json:"excluded_ip_ranges"`
		PermittedEmails     []string `json:"permitted_emails"`
		MaxLeafValidityDays int      `json:"max_leaf_validity_days"`
		CustomCRLURLs       []string `json:"custom_crl_urls"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	if p.failInvalid(w, r,
		p.validateCASubject(req.Slug, req.CommonName, req.Organization, req.OrgUnit, req.Country, req.Locality, req.KeyAlgorithm, false),
		validateRange("validity_years", req.ValidityYears, 1, 20),
		validateRange("max_leaf_validity_days", req.MaxLeafValidityDays, 1, maxLeafDay),
		validateSubCAPurpose(req.Purpose),
		validatePermittedDomains(req.PermittedDomains),
		validatePermittedDomains(req.ExcludedDomains),
		validateCIDRsList(req.PermittedIPRanges),
		validateCIDRsList(req.ExcludedIPRanges),
		validatePermittedEmails(req.PermittedEmails)) {
		return
	}
	crl, ok := validRevocationURLs(req.CustomCRLURLs, true)
	if !ok {
		p.fail(w, r, http.StatusBadRequest, "msg.api.crl_urls_invalid")
		return
	}
	opts := pki.CASubjectOptions{
		Country:             req.Country,
		OrgUnit:             req.OrgUnit,
		Locality:            req.Locality,
		CustomCRLURLs:       crl,
		Purpose:             req.Purpose,
		ExcludedDomains:     trimNonEmpty(req.ExcludedDomains),
		PermittedIPRanges:   trimNonEmpty(req.PermittedIPRanges),
		ExcludedIPRanges:    trimNonEmpty(req.ExcludedIPRanges),
		PermittedEmails:     trimNonEmpty(req.PermittedEmails),
		MaxLeafValidityDays: req.MaxLeafValidityDays,
	}
	var (
		ca  *store.CertificateAuthority
		err error
	)
	if strings.TrimSpace(req.RootCAID) == "" {
		ca, err = p.PKI.CreateExternalSubCACSRWithOptions(scope, scope.TenantID, req.Slug, req.CommonName, req.Organization, req.KeyAlgorithm, opts)
	} else {
		ca, err = p.PKI.CreateIssuingSubCAWithOptions(scope, scope.TenantID, req.RootCAID, req.RootPassphrase, req.Slug, req.CommonName, req.Organization, req.KeyAlgorithm, req.ValidityYears, trimNonEmpty(req.PermittedDomains), opts)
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
		CustomCRLURLs  []string `json:"custom_crl_urls"`
		CustomOCSPURLs []string `json:"custom_ocsp_urls"`
		CustomAIAURLs  []string `json:"custom_aia_urls"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	// The URLs end up in every new certificate – absolute URLs only, limited. The CDP may also be ldap (AD: ldap:///CN=… without host).
	crl, ok1 := validRevocationURLs(req.CustomCRLURLs, true)
	ocsp, ok2 := validRevocationURLs(req.CustomOCSPURLs, false)
	aia, ok3 := validRevocationURLs(req.CustomAIAURLs, true)
	if !ok1 || !ok2 || !ok3 {
		p.fail(w, r, http.StatusBadRequest, "msg.api.crl_urls_invalid")
		return
	}
	ca.CustomCRLURLs, ca.CustomOCSPURLs, ca.CustomAIAURLs = crl, ocsp, aia
	if err := p.Repo.SaveCA(scope, ca); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "pki.ca_crl_urls_updated", "ca", ca.ID, map[string]any{"crl": crl, "ocsp": ocsp, "aia": aia})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, scrubCA(ca))
}

func validRevocationURLs(in []string, allowLDAP bool) ([]string, bool) {
	cleaned := trimNonEmpty(in)
	if len(cleaned) > 10 {
		return nil, false
	}
	for _, u := range cleaned {
		parsed, err := url.Parse(u)
		if err != nil || len(u) > 512 {
			return nil, false
		}
		web := (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != ""
		if !web && !(allowLDAP && parsed.Scheme == "ldap") {
			return nil, false
		}
	}
	return cleaned, true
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
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	cnCheck := (*invalid)(nil)
	if strings.TrimSpace(req.CommonName) == "" || utf8.RuneCountInString(req.CommonName) > 64 {
		cnCheck = bad("msg.api.field_length", "Common Name", 1, 64)
	}
	profileCheck, algCheck := (*invalid)(nil), (*invalid)(nil)
	if !profiles[req.Profile] {
		profileCheck = bad("msg.api.profile_invalid", req.Profile)
	}
	if !keyAlgs[req.KeyAlgorithm] {
		algCheck = bad("msg.api.key_algorithm_invalid", req.KeyAlgorithm)
	}
	if p.failInvalid(w, r, cnCheck, profileCheck, algCheck,
		validateLeafSubject(req.Name, req.SubjectOrg, req.SubjectOU, req.SubjectCountry, req.SubjectLocality, req.Owner, req.Notes),
		validateRange("validity_days", req.ValidityDays, 1, maxLeafDay),
		validateSANs(req.SANDNS, req.SANIPs, req.SANEmails)) {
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
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}

	existingCert, err := p.Repo.GetCertificate(scope, certID)
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}

	// For public ACME certificates, revoke at the public CA first (fail closed so local DB never claims a bogus revocation).
	if existingCert.SourceType == "public_acme" && existingCert.Status != "revoked" {
		if p.ACMEClient == nil || existingCert.ACMEAccountID == "" {
			p.fail(w, r, http.StatusBadRequest, "msg.api.acme_revoke_missing_account")
			return
		}
		acc, aErr := p.Repo.GetACMEAccount(scope, existingCert.ACMEAccountID)
		if aErr != nil {
			p.fail(w, r, http.StatusBadRequest, "msg.api.acme_revoke_missing_account")
			return
		}
		if rErr := p.ACMEClient.RevokePublicCert(r.Context(), scope, existingCert, acc, req.Reason); rErr != nil {
			p.fail(w, r, http.StatusBadGateway, "msg.api.acme_revoke_failed", rErr)
			return
		}
	}

	cert, err := p.PKI.RevokeCertificate(scope, certID, req.Reason)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	// Generate a new CRL immediately and push it to all configured third-party systems (SFTP/S3/SMB/AD CDP/webhook).
	if cert.IssuingCAID != "" {
		if bundle, gErr := p.Revocation.RefreshCRL(cert.IssuingCAID); gErr != nil {
			log.Printf("[Revocation] CRL refresh failed for CA %s after cert %s revocation: %v", cert.IssuingCAID, cert.ID, gErr)
		} else if pErr := p.Publishers.PublishAll(r.Context(), scope, cert.IssuingCAID, bundle); pErr != nil {
			log.Printf("[Revocation] CRL publish failed for CA %s: %v", cert.IssuingCAID, pErr)
		}
	}
	p.Audit.Record(scope.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "cert.revoked", "certificate", cert.ID, map[string]any{
		"serial":      cert.SerialNumber,
		"reason":      req.Reason,
		"source_type": cert.SourceType,
	})
	writeJSON(w, http.StatusOK, scrubCert(cert))
}

func (p *Platform) handleSignInternalCSR(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	if !p.Repo.IsInternalPKIEnabled() {
		p.fail(w, r, http.StatusServiceUnavailable, "msg.api.pki_module_disabled")
		return
	}
	var req struct {
		Name         string `json:"name"`
		SubCAID      string `json:"sub_ca_id"`
		Profile      string `json:"profile"`
		CSRPEM       string `json:"csr_pem"`
		Owner        string `json:"owner"`
		Notes        string `json:"notes"`
		ValidityDays int    `json:"validity_days"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 128*1024)).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	if strings.TrimSpace(req.CSRPEM) == "" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.csr_required")
		return
	}
	var profileCheck *invalid
	if !profiles[req.Profile] {
		profileCheck = bad("msg.api.profile_invalid", req.Profile)
	}
	if p.failInvalid(w, r, profileCheck,
		validateLeafSubject(req.Name, "", "", "", "", req.Owner, req.Notes),
		validateRange("validity_days", req.ValidityDays, 1, maxLeafDay)) {
		return
	}
	cert, err := p.PKI.SignExternalCSR(scope, scope.TenantID, req.SubCAID, req.Name, req.Profile, req.CSRPEM, req.Owner, req.Notes, req.ValidityDays)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "cert.csr_signed", "certificate", cert.ID, map[string]string{"cn": cert.CommonName, "profile": cert.Profile})
	writeJSON(w, http.StatusCreated, scrubCert(cert))
}

func (p *Platform) handleRevokeSubCA(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	caID := r.PathValue("id")
	var req struct {
		RootPassphrase string `json:"root_passphrase"`
		Reason         int    `json:"reason"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	if strings.TrimSpace(req.RootPassphrase) == "" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.root_passphrase_required")
		return
	}
	subCA, err := p.PKI.RevokeSubCA(scope, caID, req.RootPassphrase, req.Reason)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	if subCA.ParentCAID != "" && p.Revocation != nil {
		if bundle, gErr := p.Revocation.GenerateCRL(subCA.ParentCAID); gErr == nil && p.Publishers != nil {
			_ = p.Publishers.PublishAll(r.Context(), scope, subCA.ParentCAID, bundle)
		}
	}
	p.Audit.Record(scope.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "pki.subca_revoked", "ca", subCA.ID, map[string]any{"slug": subCA.Slug, "reason": req.Reason})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, scrubCA(subCA))
}

func (p *Platform) handleRefreshRootCRL(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	caID := r.PathValue("id")
	var req struct {
		RootPassphrase string `json:"root_passphrase"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	if strings.TrimSpace(req.RootPassphrase) == "" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.root_passphrase_required")
		return
	}
	rootCA, err := p.PKI.RefreshRootCRL(scope, caID, req.RootPassphrase)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	if p.Revocation != nil {
		if bundle, gErr := p.Revocation.GenerateCRL(rootCA.ID); gErr == nil && p.Publishers != nil {
			_ = p.Publishers.PublishAll(r.Context(), scope, rootCA.ID, bundle)
		}
	}
	p.Audit.Record(scope.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "pki.root_crl_refreshed", "ca", rootCA.ID, map[string]any{"crl_number": rootCA.CRLNumber})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, scrubCA(rootCA))
}

func (p *Platform) handleIssueDelegatedOCSPResponder(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	caID := r.PathValue("id")
	var req struct {
		ValidityDays int `json:"validity_days"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4*1024)).Decode(&req)
	ca, err := p.PKI.IssueDelegatedOCSPResponder(scope, caID, req.ValidityDays)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	if p.Revocation != nil {
		p.Revocation.InvalidateOCSPCache(ca.ID)
	}
	p.Audit.Record(scope.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "pki.ocsp_responder_issued", "ca", ca.ID, map[string]any{
		"slug":      ca.Slug,
		"not_after": ca.OCSPResponderNotAfter,
	})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, scrubCA(ca))
}
