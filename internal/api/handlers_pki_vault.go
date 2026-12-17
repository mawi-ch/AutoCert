package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mawi-ch/AutoCert/internal/acmeserver"
	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/scheduler"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// --- Externe Sub-CA Aktivierung (AD CS / Offline Root-CA) ---

func (p *Platform) handleActivateExternalSubCA(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	caID := r.PathValue("id")
	var req struct {
		CertPEM  string `json:"cert_pem"`
		ChainPEM string `json:"chain_pem"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 128*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	ca, err := p.PKI.ActivateExternalSubCA(scope, caID, req.CertPEM, req.ChainPEM)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "pki.external_subca_activated", "ca", ca.ID, map[string]string{"slug": ca.Slug})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, scrubCA(ca))
}

// --- Certificate vault: detail view, audited export (PEM & .pfx) & foreign import ---

func (p *Platform) handleGetCertificateDetail(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	cert, err := p.Repo.GetCertificate(scope, r.PathValue("id"))
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":                      cert.ID,
		"name":                    cert.Name,
		"source_type":             cert.SourceType,
		"issuing_ca_id":           cert.IssuingCAID,
		"acme_account_id":         cert.ACMEAccountID,
		"dns_provider_id":         cert.DNSProviderID,
		"acme_profile":            cert.ACMEProfile,
		"profile":                 cert.Profile,
		"common_name":             cert.CommonName,
		"san_dns":                 cert.SANDNS,
		"san_ips":                 cert.SANIPs,
		"san_emails":              cert.SANEmails,
		"key_algorithm":           cert.KeyAlgorithm,
		"renew_before_days":       cert.RenewBeforeDays,
		"replaces_cert_id":        cert.ReplacesCertID,
		"serial_number":           cert.SerialNumber,
		"thumbprint_sha256":       cert.ThumbprintSHA256,
		"thumbprint_sha1":         cert.ThumbprintSHA1,
		"status":                  cert.Status,
		"not_before":              cert.NotBefore,
		"not_after":               cert.NotAfter,
		"revoked_at":              cert.RevokedAt,
		"revocation_reason":       cert.RevocationReason,
		"cert_pem":                cert.CertPEM,
		"chain_pem":               cert.ChainPEM,
		"has_private_key":         cert.PrivateKeySealed != nil,
		"owner":                   cert.Owner,
		"notes":                   cert.Notes,
		"renewable":               scheduler.Renewable(cert),
		"next_renewal_at":         scrubCert(cert).NextRenewalAt,
		"renewed_by_id":           cert.RenewedByID,
		"revoke_at":               cert.RevokeAt,
		"ari_window_start":        cert.ARIWindowStart,
		"ari_window_end":          cert.ARIWindowEnd,
		"ari_explanation_url":     cert.ARIExplanationURL,
		"renewal_fail_count":      cert.RenewalFailCount,
		"next_renewal_attempt_at": cert.NextRenewalAttemptAt,
		"last_error":              cert.LastError,
	})
}

// handleRenewCertificate reissues with the same values; the old certificate is optionally revoked with a delay.
func (p *Platform) handleRenewCertificate(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		RevokeAfterDays *int `json:"revoke_after_days"` // null = do not revoke, 0 = immediately
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024)).Decode(&req); err != nil && err != io.EOF {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	if req.RevokeAfterDays != nil && (*req.RevokeAfterDays < 0 || *req.RevokeAfterDays > 365) {
		p.fail(w, r, http.StatusBadRequest, "msg.api.revoke_after_days_range")
		return
	}
	if p.Scheduler == nil {
		p.fail(w, r, http.StatusServiceUnavailable, "msg.api.cert_not_renewable")
		return
	}
	scope.Actor = claims.Username
	cert, err := p.Scheduler.RenewCertificate(r.Context(), scope, r.PathValue("id"), req.RevokeAfterDays)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusCreated, scrubCert(cert))
}

// handleCertificateEvents returns the timeline of a certificate and all its renewals, newest first.
func (p *Platform) handleCertificateEvents(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	events, err := p.Repo.ListCertEvents(r.Context(), scope, r.PathValue("id"), 200)
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, events)
}

func (p *Platform) handleUpdateCertificateMetadata(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Owner                 string  `json:"owner"`
		Notes                 string  `json:"notes"`
		RenewBeforeDays       *int    `json:"renew_before_days"`
		FallbackACMEAccountID *string `json:"fallback_acme_account_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	if req.RenewBeforeDays != nil && (*req.RenewBeforeDays < 0 || *req.RenewBeforeDays > 90) {
		p.fail(w, r, http.StatusBadRequest, "msg.api.range_invalid", "renew_before_days", 0, 90)
		return
	}
	req.Owner, req.Notes = strings.TrimSpace(req.Owner), strings.TrimSpace(req.Notes)
	if utf8.RuneCountInString(req.Owner) > 200 || utf8.RuneCountInString(req.Notes) > 2000 {
		p.fail(w, r, http.StatusBadRequest, "msg.api.cert_metadata_too_long")
		return
	}
	cert, err := p.Repo.UpdateCertificateMetadata(scope, r.PathValue("id"), req.Owner, req.Notes, req.RenewBeforeDays, req.FallbackACMEAccountID)
	if err != nil {
		status := http.StatusNotFound
		if i18n.Key(err) == "msg.store.fallback_account_invalid" {
			status = http.StatusBadRequest
		}
		p.failErr(w, r, status, err)
		return
	}
	p.Audit.Record(cert.TenantID, claims.Username, r.RemoteAddr, "cert.metadata_updated", "certificate", cert.ID, map[string]string{"owner": cert.Owner})
	writeJSON(w, http.StatusOK, scrubCert(cert))
}

func (p *Platform) handleExportCertificate(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	cert, err := p.Repo.GetCertificate(scope, r.PathValue("id"))
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	var req struct {
		Format      string `json:"format"`       // pem_cert, pem_fullchain, pem_bundle, pfx
		PFXPassword string `json:"pfx_password"` // required when format == "pfx"
		LegacyPFX   bool   `json:"legacy_pfx"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}

	safeName := store.NormalizeSlug(cert.CommonName)
	if safeName == "" {
		safeName = "certificate"
	}

	switch req.Format {
	case "pem_cert":
		writeJSON(w, http.StatusOK, map[string]string{
			"filename": safeName + ".crt",
			"mime":     "application/x-pem-file",
			"data_b64": base64.StdEncoding.EncodeToString([]byte(cert.CertPEM)),
		})
		return

	case "der_cert":
		leaf, lErr := pki.ParseCertPEM(cert.CertPEM)
		if lErr != nil {
			p.failErr(w, r, http.StatusBadRequest, lErr)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"filename": safeName + ".cer",
			"mime":     "application/pkix-cert",
			"data_b64": base64.StdEncoding.EncodeToString(leaf.Raw),
		})
		return

	case "pem_chain":
		writeJSON(w, http.StatusOK, map[string]string{
			"filename": safeName + ".chain.pem",
			"mime":     "application/x-pem-file",
			"data_b64": base64.StdEncoding.EncodeToString([]byte(cert.ChainPEM)),
		})
		return

	case "pkcs7":
		p7b, pErr := pki.BuildPKCS7DegenerateDER(cert.CertPEM, cert.ChainPEM)
		if pErr != nil {
			p.failErr(w, r, http.StatusBadRequest, pErr)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"filename": safeName + ".p7b",
			"mime":     "application/pkcs7-mime",
			"data_b64": base64.StdEncoding.EncodeToString(p7b),
		})
		return

	case "pem_fullchain":
		writeJSON(w, http.StatusOK, map[string]string{
			"filename": safeName + ".fullchain.pem",
			"mime":     "application/x-pem-file",
			"data_b64": base64.StdEncoding.EncodeToString([]byte(cert.CertPEM + cert.ChainPEM)),
		})
		return

	case "pem_bundle", "pfx":
		// Strict RBAC check & mandatory audit log for private key export!
		if !claims.HasPermission(scope.TenantID, auth.PermExportKey) {
			// Denied export attempts are security-relevant and are logged.
			p.Audit.Record(scope.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "cert.private_key_export_denied", "certificate", cert.ID, map[string]string{"format": req.Format})
			p.Repo.SyncAudit()
			p.fail(w, r, http.StatusForbidden, "msg.api.export_key_forbidden")
			return
		}
		if cert.PrivateKeySealed == nil {
			p.fail(w, r, http.StatusBadRequest, "msg.api.no_private_key")
			return
		}
		tenant, tErr := p.Repo.GetTenant(scope, cert.TenantID)
		if tErr != nil {
			p.failErr(w, r, http.StatusBadRequest, tErr)
			return
		}
		privPEM, kErr := p.Vault.OpenTenantSecret(cert.TenantID, tenant.WrappedDEK, "cert_key", cert.ID, cert.PrivateKeySealed)
		if kErr != nil {
			p.fail(w, r, http.StatusInternalServerError, "msg.api.key_decrypt_failed", kErr)
			return
		}
		defer acrypto.ZeroBytes(privPEM)

		if req.Format == "pem_bundle" {
			p.Audit.Record(scope.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "cert.private_key_exported", "certificate", cert.ID, map[string]string{
				"cn":     cert.CommonName,
				"format": req.Format,
			})
			p.Repo.SyncAudit()
			combined := cert.CertPEM + cert.ChainPEM + "\n" + string(privPEM)
			writeJSON(w, http.StatusOK, map[string]string{
				"filename": safeName + ".bundle.pem",
				"mime":     "application/x-pem-file",
				"data_b64": base64.StdEncoding.EncodeToString([]byte(combined)),
			})
			return
		}

		pfxBytes, pErr := pki.ExportPKCS12WithOptions(cert.CertPEM, cert.ChainPEM, string(privPEM), req.PFXPassword, req.LegacyPFX)
		if pErr != nil {
			p.failErr(w, r, http.StatusBadRequest, pErr)
			return
		}
		p.Audit.Record(scope.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "cert.private_key_exported", "certificate", cert.ID, map[string]string{
			"cn":     cert.CommonName,
			"format": req.Format,
		})
		p.Repo.SyncAudit()
		writeJSON(w, http.StatusOK, map[string]string{
			"filename": safeName + ".pfx",
			"mime":     "application/x-pkcs12",
			"data_b64": base64.StdEncoding.EncodeToString(pfxBytes),
		})
		return

	default:
		p.fail(w, r, http.StatusBadRequest, "msg.api.export_format_unknown")
	}
}

func (p *Platform) handleImportCertificate(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Name        string `json:"name"`
		PFXBase64   string `json:"pfx_base64"`
		PFXPassword string `json:"pfx_password"`
		CertPEM     string `json:"cert_pem"`
		ChainPEM    string `json:"chain_pem"`
		KeyPEM      string `json:"key_pem"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.import_name_required")
		return
	}

	var pfxBytes []byte
	if strings.TrimSpace(req.PFXBase64) != "" {
		var err error
		pfxBytes, err = base64.StdEncoding.DecodeString(strings.TrimSpace(req.PFXBase64))
		if err != nil {
			p.fail(w, r, http.StatusBadRequest, "msg.api.pfx_base64_invalid")
			return
		}
	}

	cert, err := p.PKI.ImportCertificate(scope, scope.TenantID, req.Name, pfxBytes, req.PFXPassword, req.CertPEM, req.ChainPEM, req.KeyPEM)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}

	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "cert.imported", "certificate", cert.ID, map[string]any{
		"cn":      cert.CommonName,
		"has_key": cert.PrivateKeySealed != nil,
	})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusCreated, scrubCert(cert))
}

// --- EAB-Tokens & CRL-Publisher (SFTP/SCP, S3/Blob, SMB, Active Directory LDAP-CDP, Webhook) ---

func (p *Platform) handleListEABTokens(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	list := p.Repo.ListEABTokens(scope)
	out := make([]map[string]any, 0, len(list))
	for _, t := range list {
		out = append(out, map[string]any{
			"id":                   t.ID,
			"issuing_ca_id":        t.IssuingCAID,
			"dns_provider_id":      t.DNSProviderID,
			"acme_account_id":      t.ACMEAccountID,
			"description":          t.Description,
			"kid":                  t.KID,
			"allowed_domains":      t.AllowedDomains,
			"allowed_source_cidrs": t.AllowedSourceCIDRs,
			"allow_preauthorized":  t.AllowPreauthorized,
			"revoked":              t.Revoked,
			"created_at":           t.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (p *Platform) handleRevokeEABToken(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	id := r.PathValue("id")
	if err := p.Repo.RevokeEABToken(scope, id); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "acme.eab_revoked", "eab_token", id, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (p *Platform) handleListCRLPublishers(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	writeJSON(w, http.StatusOK, scrubPublishers(p.Repo.ListPublishersByCA(scope, ""), i18n.FromRequest(r)))
}

func (p *Platform) handleCreateCRLPublisher(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		CAID          string          `json:"ca_id"`
		Name          string          `json:"name"`
		PublisherType string          `json:"publisher_type"` // sftp_scp, s3_blob, smb_share, ad_ldap_cdp, webhook_rest
		RelayAgentID  string          `json:"relay_agent_id"`
		Config        json.RawMessage `json:"config"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	if req.CAID == "" || strings.TrimSpace(req.Name) == "" || req.PublisherType == "" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.publisher_fields_required")
		return
	}
	if _, err := p.Repo.GetCA(scope, req.CAID); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	if relayID := strings.TrimSpace(req.RelayAgentID); relayID != "" {
		ag, err := p.Repo.GetAgent(scope, relayID)
		if err != nil {
			p.failErr(w, r, http.StatusBadRequest, err)
			return
		}
		if !ag.IsSiteRelay {
			p.fail(w, r, http.StatusBadRequest, "msg.api.crl_relay_requires_site_relay")
			return
		}
	}
	tenant, err := p.Repo.GetTenant(scope, scope.TenantID)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}

	cfgMap := map[string]any{}
	if len(req.Config) > 0 && string(req.Config) != "null" {
		if err := json.Unmarshal(req.Config, &cfgMap); err != nil {
			p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
			return
		}
	}

	if req.PublisherType == "smb_share" && strings.TrimSpace(req.RelayAgentID) == "" && !scope.IsSuperAdmin {
		targetDir, _ := cfgMap["target_dir"].(string)
		baseDir := strings.TrimSpace(os.Getenv("AUTOCERT_CRL_PUBLISH_DIR"))
		if baseDir == "" || !isSubpath(baseDir, targetDir) {
			p.fail(w, r, http.StatusForbidden, "msg.api.crl_dir_restricted")
			return
		}
	}
	if req.PublisherType == "sftp_scp" && !scope.IsSuperAdmin {
		if kp, _ := cfgMap["ssh_key_path"].(string); strings.TrimSpace(kp) != "" {
			p.fail(w, r, http.StatusForbidden, "msg.api.crl_scp_keypath_forbidden")
			return
		}
	}

	secretMap := map[string]string{}
	for _, k := range []string{"hmac_secret", "bearer_or_sas_token", "bind_password", "ssh_private_key", "password", "token", "secret"} {
		if v, ok := cfgMap[k].(string); ok && v != "" {
			secretMap[k] = v
		}
		delete(cfgMap, k)
	}
	cleanCfg, _ := json.Marshal(cfgMap)

	pubID := store.NewUUID()
	var sealedCreds *acrypto.SealedBlob
	if len(secretMap) > 0 {
		rawSec, _ := json.Marshal(secretMap)
		sealedCreds, err = p.Vault.SealTenantSecret(scope.TenantID, tenant.WrappedDEK, "pub_cred", pubID, rawSec)
		acrypto.ZeroBytes(rawSec)
		if err != nil {
			p.failErr(w, r, http.StatusInternalServerError, err)
			return
		}
	}

	pub := &store.CRLPublisher{
		ID:                pubID,
		TenantID:          scope.TenantID,
		CAID:              req.CAID,
		Name:              strings.TrimSpace(req.Name),
		PublisherType:     req.PublisherType,
		Formats:           []string{"der", "pem", "json", "csv"},
		ConfigJSON:        cleanCfg,
		CredentialsSealed: sealedCreds,
		RelayAgentID:      strings.TrimSpace(req.RelayAgentID),
		Enabled:           true,
	}
	if err := p.Repo.SavePublisher(scope, pub); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "crl.publisher_created", "crl_publisher", pub.ID, map[string]string{
		"name": pub.Name,
		"type": pub.PublisherType,
	})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusCreated, scrubPublisher(pub, i18n.FromRequest(r)))
}

func (p *Platform) handlePublishCRLNow(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	pub, err := p.Repo.GetPublisher(scope, r.PathValue("id"))
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	bundle, err := p.Revocation.RefreshCRL(pub.CAID)
	if err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.crl_generation_failed", err)
		return
	}
	errs := p.Publishers.PublishAll(r.Context(), scope, pub.CAID, bundle)
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "crl.published_manual", "crl_publisher", pub.ID, map[string]int{"errors": len(errs)})
	p.Repo.SyncAudit()
	if len(errs) > 0 {
		p.fail(w, r, http.StatusBadGateway, "msg.api.crl_publish_failed", errs[0])
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": msg(r, "msg.api.crl_published")})
}

func (p *Platform) handleDeleteCRLPublisher(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	id := r.PathValue("id")
	if err := p.Repo.DeletePublisher(scope, id); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "crl.publisher_deleted", "crl_publisher", id, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func resolveExistingAncestor(p string) (string, error) {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved, nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	parent := filepath.Dir(p)
	if parent == p {
		return p, nil
	}
	resolvedParent, err := resolveExistingAncestor(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(resolvedParent, filepath.Base(p)), nil
}

func isSubpath(baseDir, target string) bool {
	absBase, err1 := filepath.Abs(filepath.Clean(baseDir))
	absTarget, err2 := filepath.Abs(filepath.Clean(target))
	if err1 != nil || err2 != nil || strings.TrimSpace(target) == "" {
		return false
	}
	if realBase, err := resolveExistingAncestor(absBase); err == nil {
		absBase = realBase
	}
	realTarget, err := resolveExistingAncestor(absTarget)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(absBase, realTarget)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (p *Platform) handleCreateEAB(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		SubCAID            string   `json:"sub_ca_id"`
		DNSProviderID      string   `json:"dns_provider_id"`
		ACMEAccountID      string   `json:"acme_account_id"`
		Description        string   `json:"description"`
		AllowedDomains     []string `json:"allowed_domains"`
		AllowedCIDRs       []string `json:"allowed_cidrs"`
		AllowPreauthorized bool     `json:"allow_preauthorized"`
		AllowWildcards     *bool    `json:"allow_wildcards"`
		ExpiresInDays      int      `json:"expires_in_days"`
		MaxCertsPerHour    int      `json:"max_certs_per_hour"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	if !validCIDRs(req.AllowedCIDRs) {
		p.fail(w, r, http.StatusBadRequest, "msg.api.acme_open_access_invalid")
		return
	}
	req.AllowedDomains = trimNonEmpty(req.AllowedDomains)
	for _, d := range req.AllowedDomains {
		if !acmeserver.ValidDomainPattern(d) {
			p.fail(w, r, http.StatusBadRequest, "msg.api.domain_pattern_invalid", d)
			return
		}
	}
	// The target is either a sub-CA (internal ACME) or a DNS provider (public ACME proxy).
	var tenantID, subCAID, dirPath string
	if req.DNSProviderID != "" {
		dp, err := p.Repo.GetDNSProvider(scope, req.DNSProviderID)
		if err != nil {
			p.failErr(w, r, http.StatusBadRequest, err)
			return
		}
		tenantID, dirPath = dp.TenantID, "public/"+dp.ID
	} else {
		ca, err := p.Repo.GetCA(scope, req.SubCAID)
		if err != nil {
			p.failErr(w, r, http.StatusBadRequest, err)
			return
		}
		tenantID, subCAID, dirPath = ca.TenantID, ca.ID, ca.Slug
	}
	req.ACMEAccountID = strings.TrimSpace(req.ACMEAccountID)
	if req.ACMEAccountID != "" {
		if req.DNSProviderID == "" {
			p.fail(w, r, http.StatusBadRequest, "msg.api.eab_acme_account_requires_proxy")
			return
		}
		if acc, err := p.Repo.GetACMEAccount(scope, req.ACMEAccountID); err != nil || acc.TenantID != tenantID {
			p.fail(w, r, http.StatusBadRequest, "msg.api.acme_open_access_invalid")
			return
		}
	}
	allowWildcards := true
	if req.AllowWildcards != nil {
		allowWildcards = *req.AllowWildcards
	}
	var exp *time.Time
	if req.ExpiresInDays > 0 {
		t := time.Now().UTC().AddDate(0, 0, req.ExpiresInDays)
		exp = &t
	}
	tok, hmacB64, err := p.ACMEServer.CreateEABProvisionerTokenWithOptions(scope, tenantID, subCAID, req.DNSProviderID, req.Description, req.AllowedDomains, req.AllowedCIDRs, req.AllowPreauthorized, acmeserver.EABTokenOptions{
		AllowWildcards:  allowWildcards,
		MaxCertsPerHour: req.MaxCertsPerHour,
		ExpiresAt:       exp,
		ACMEAccountID:   req.ACMEAccountID,
	})
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "acme.eab_created", "eab_token", tok.ID, map[string]any{"kid": tok.KID, "domains": tok.AllowedDomains})
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":              tok.ID,
		"kid":             tok.KID,
		"hmac_key":        hmacB64,
		"allowed_domains": tok.AllowedDomains,
		"directory_url":   fmt.Sprintf("https://%s%s/acme/%s/directory", p.Cfg.BaseDomain, p.Cfg.EnrollListenAddr, dirPath),
	})
}

func validCIDRs(cidrs []string) bool {
	for _, c := range cidrs {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(c)); err != nil {
			return false
		}
	}
	return true
}

// decodeOpenAccess reads {"open_access": null | {"allowed_domains": [...], "allowed_cidrs": [...]}}.
// Without EAB, domains AND source networks are mandatory – otherwise anyone in the listener ACL could request arbitrary names.
func decodeOpenAccess(r *http.Request) (*store.ACMEOpenAccess, string, bool) {
	var req struct {
		OpenAccess    *store.ACMEOpenAccess `json:"open_access"`
		ACMEAccountID string                `json:"acme_account_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		return nil, "", false
	}
	oa := req.OpenAccess
	if oa != nil {
		oa.AllowedDomains = trimNonEmpty(oa.AllowedDomains)
		oa.AllowedCIDRs = trimNonEmpty(oa.AllowedCIDRs)
		if len(oa.AllowedDomains) == 0 || len(oa.AllowedCIDRs) == 0 || !validCIDRs(oa.AllowedCIDRs) {
			return nil, "", false
		}
		for _, d := range oa.AllowedDomains {
			if !acmeserver.ValidDomainPattern(d) {
				return nil, "", false
			}
		}
	}
	return oa, req.ACMEAccountID, true
}

func trimNonEmpty(in []string) []string {
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (p *Platform) handleUpdateCAACMEAccess(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	ca, err := p.Repo.GetCA(scope, r.PathValue("id"))
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	oa, _, ok := decodeOpenAccess(r)
	if !ok {
		p.fail(w, r, http.StatusBadRequest, "msg.api.acme_open_access_invalid")
		return
	}
	ca.ACMEOpenAccess = oa
	if err := p.Repo.SaveCA(scope, ca); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Audit.Record(ca.TenantID, claims.Username, r.RemoteAddr, "acme.open_access_updated", "ca", ca.ID, map[string]any{"open_access": oa})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, scrubCA(ca))
}

func (p *Platform) handleUpdateDNSProviderACMEAccess(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	dp, err := p.Repo.GetDNSProvider(scope, r.PathValue("id"))
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	oa, accountID, ok := decodeOpenAccess(r)
	if !ok {
		p.fail(w, r, http.StatusBadRequest, "msg.api.acme_open_access_invalid")
		return
	}
	if accountID != "" {
		acc, err := p.Repo.GetACMEAccount(scope, accountID)
		if err != nil || acc.TenantID != dp.TenantID {
			p.fail(w, r, http.StatusBadRequest, "msg.api.acme_open_access_invalid")
			return
		}
	}
	dp.ACMEOpenAccess, dp.ACMEAccountID = oa, accountID
	if err := p.Repo.SaveDNSProvider(scope, dp); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Audit.Record(dp.TenantID, claims.Username, r.RemoteAddr, "acme.open_access_updated", "dns_provider", dp.ID, map[string]any{"open_access": oa, "acme_account_id": accountID})
	p.Repo.SyncAudit()
	dp.CredentialsSealed = nil
	writeJSON(w, http.StatusOK, dp)
}
