package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/mawi-ch/AutoCert/internal/acmeclient"
	"github.com/mawi-ch/AutoCert/internal/acmeserver"
	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/dnscheck"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func (p *Platform) handleListDNSTemplates(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims) {
	lang := string(i18n.FromRequest(r))
	writeJSON(w, http.StatusOK, append(localizeProviderTemplates(acmeclient.GetProviderTemplates(), lang), moduleDNSTemplates(lang)...))
}

func (p *Platform) handleListDNSProviders(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	list := p.Repo.ListDNSProviders(scope)
	// Do not return secret API tokens in plain text via list GET
	sanitized := make([]map[string]any, 0, len(list))
	for _, item := range list {
		encMode := "v=1 (AES-256-GCM)"
		if item.CredentialsSealed != nil && item.CredentialsSealed.Version == 0 {
			encMode = "v=0 (Klartext)"
		}
		sanitized = append(sanitized, map[string]any{
			"id":                          item.ID,
			"tenant_id":                   item.TenantID,
			"name":                        item.Name,
			"provider_code":               item.ProviderCode,
			"challenge_alias_domain":      item.ChallengeAliasDomain,
			"allowed_domains":             item.AllowedDomains,
			"propagation_timeout_seconds": item.PropagationTimeoutSeconds,
			"storage_mode":                encMode,
			"acme_account_id":             item.ACMEAccountID,
			"acme_open_access":            item.ACMEOpenAccess,
			"created_at":                  item.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, sanitized)
}

func (p *Platform) handleCreateDNSProvider(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Name                      string          `json:"name"`
		ProviderCode              string          `json:"provider_code"`
		ChallengeAliasDomain      string          `json:"challenge_alias_domain"`
		AllowedDomains            []string        `json:"allowed_domains"`
		PropagationTimeoutSeconds int             `json:"propagation_timeout_seconds"`
		Credentials               json.RawMessage `json:"credentials"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || req.ProviderCode == "" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.provider_fields_required")
		return
	}
	req.ChallengeAliasDomain = strings.Trim(strings.ToLower(strings.TrimSpace(req.ChallengeAliasDomain)), ".")
	if !validAliasDomain(req.ChallengeAliasDomain) {
		p.fail(w, r, http.StatusBadRequest, "msg.api.alias_domain_invalid", req.ChallengeAliasDomain)
		return
	}
	req.AllowedDomains = trimNonEmpty(req.AllowedDomains)
	for _, d := range req.AllowedDomains {
		if !acmeserver.ValidDomainPattern(d) {
			p.fail(w, r, http.StatusBadRequest, "msg.api.domain_pattern_invalid", d)
			return
		}
	}

	// Validate all required fields of the selected DNS-01 driver up front!
	if _, err := acmeclient.NewSolver(req.ProviderCode, req.Credentials); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	if req.ProviderCode == "agent_windows_dns" && !p.agentInScope(scope, req.Credentials) {
		p.fail(w, r, http.StatusBadRequest, "msg.store.agent_not_found")
		return
	}

	tenant, err := p.Repo.GetTenant(scope, scope.TenantID)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}

	provID := store.NewUUID()
	sealedCreds, err := p.Vault.SealTenantSecret(scope.TenantID, tenant.WrappedDEK, "dns_creds", provID, req.Credentials)
	if err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	if req.PropagationTimeoutSeconds <= 0 {
		req.PropagationTimeoutSeconds = 90
	}
	if p.failInvalid(w, r, validateRange("propagation_timeout_seconds", req.PropagationTimeoutSeconds, 10, 600)) {
		return
	}

	dp := &store.DNSProvider{
		ID:                        provID,
		TenantID:                  scope.TenantID,
		Name:                      req.Name,
		ProviderCode:              strings.ToLower(strings.TrimSpace(req.ProviderCode)),
		ChallengeAliasDomain:      req.ChallengeAliasDomain,
		AllowedDomains:            req.AllowedDomains,
		CredentialsSealed:         sealedCreds,
		PropagationTimeoutSeconds: req.PropagationTimeoutSeconds,
	}
	if err := p.Repo.SaveDNSProvider(scope, dp); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}

	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "dns.provider_created", "dns_provider", dp.ID, map[string]string{
		"name":     dp.Name,
		"provider": dp.ProviderCode,
		"alias":    dp.ChallengeAliasDomain,
	})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":                     dp.ID,
		"name":                   dp.Name,
		"provider_code":          dp.ProviderCode,
		"challenge_alias_domain": dp.ChallengeAliasDomain,
	})
}

func (p *Platform) handleDeleteDNSProvider(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	id := r.PathValue("id")
	if err := p.Repo.DeleteDNSProvider(scope, id); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "dns.provider_deleted", "dns_provider", id, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// handleUpdateDNSProvider changes name, challenge zone, allowed domains and propagation time; credentials stay unchanged.
func (p *Platform) handleUpdateDNSProvider(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Name                      string   `json:"name"`
		ChallengeAliasDomain      string   `json:"challenge_alias_domain"`
		AllowedDomains            []string `json:"allowed_domains"`
		PropagationTimeoutSeconds int      `json:"propagation_timeout_seconds"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	dp, err := p.Repo.GetDNSProvider(scope, r.PathValue("id"))
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.ChallengeAliasDomain = strings.Trim(strings.ToLower(strings.TrimSpace(req.ChallengeAliasDomain)), ".")
	if req.Name == "" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.provider_fields_required")
		return
	}
	if !validAliasDomain(req.ChallengeAliasDomain) {
		p.fail(w, r, http.StatusBadRequest, "msg.api.alias_domain_invalid", req.ChallengeAliasDomain)
		return
	}
	if req.AllowedDomains != nil {
		req.AllowedDomains = trimNonEmpty(req.AllowedDomains)
		for _, d := range req.AllowedDomains {
			if !acmeserver.ValidDomainPattern(d) {
				p.fail(w, r, http.StatusBadRequest, "msg.api.domain_pattern_invalid", d)
				return
			}
		}
		dp.AllowedDomains = req.AllowedDomains
	}
	if p.failInvalid(w, r, validateRange("propagation_timeout_seconds", req.PropagationTimeoutSeconds, 10, 600)) {
		return
	}
	dp.Name, dp.ChallengeAliasDomain, dp.PropagationTimeoutSeconds = req.Name, req.ChallengeAliasDomain, req.PropagationTimeoutSeconds
	if err := p.Repo.SaveDNSProvider(scope, dp); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "dns.provider_updated", "dns_provider", dp.ID, map[string]string{
		"name": dp.Name, "alias": dp.ChallengeAliasDomain, "propagation": fmt.Sprint(dp.PropagationTimeoutSeconds),
	})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]any{"id": dp.ID, "name": dp.Name, "challenge_alias_domain": dp.ChallengeAliasDomain, "allowed_domains": dp.AllowedDomains, "propagation_timeout_seconds": dp.PropagationTimeoutSeconds})
}

// handleTestDNSProvider starts a DNS-01 test without a CA (set a test TXT, check propagation, delete) as a job.
func (p *Platform) handleTestDNSProvider(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Domain string `json:"domain"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil || !validHostname(strings.TrimSpace(req.Domain), true) {
		p.fail(w, r, http.StatusBadRequest, "msg.api.domain_invalid")
		return
	}
	dp, err := p.Repo.GetDNSProvider(scope, r.PathValue("id"))
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	domain := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(req.Domain)), "*.")
	if len(dp.AllowedDomains) > 0 && !acmeserver.MatchesDomainPolicy(domain, dp.AllowedDomains) {
		p.fail(w, r, http.StatusForbidden, "msg.api.dns_provider_domain_forbidden", domain)
		return
	}
	tenantID, user, remote := scope.TenantID, claims.Username, r.RemoteAddr
	job, ok := p.jobs.tryStart(tenantID, "dns_test", domain, func(ctx context.Context) (string, error) {
		var steps []store.CertEvent
		ctx = acmeclient.WithProgress(ctx, func(code string, args map[string]string) {
			steps = append(steps, store.CertEvent{At: time.Now().UTC(), Code: code, Args: args})
		})
		err := p.ACMEClient.TestDNS01(ctx, scope, tenantID, domain, dp)
		details := map[string]any{"domain": domain, "result": "ok"}
		if err != nil {
			details["result"], details["steps"] = err.Error(), steps // kept beyond the in-memory job
		}
		p.Audit.Record(tenantID, user, remote, "dns.provider_tested", "dns_provider", dp.ID, details)
		p.Repo.SyncAudit()
		return "", err
	})
	if !ok {
		p.fail(w, r, http.StatusTooManyRequests, "msg.api.too_many_jobs")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": job.ID})
}

func (p *Platform) handleCheckCNAMEDelegation(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, _ store.AccessScope) {
	var req struct {
		Domain               string `json:"domain"`
		ChallengeAliasDomain string `json:"challenge_alias_domain"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil || strings.TrimSpace(req.Domain) == "" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.domain_invalid")
		return
	}
	srv := ""
	if s, err := dnscheck.Server(p.Repo.GetSystemSettings(p.defaultSystemSettings()).DNSServerFor(req.Domain)); err == nil {
		srv = s
	}
	diag := acmeclient.CheckCNAMEDelegationVia(r.Context(), srv, req.Domain, req.ChallengeAliasDomain, i18n.FromRequest(r))
	writeJSON(w, http.StatusOK, diag)
}

func (p *Platform) handleListACMEAccounts(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	list := p.Repo.ListACMEAccounts(scope)
	out := make([]map[string]any, 0, len(list))
	for _, acc := range list {
		out = append(out, map[string]any{
			"id":              acc.ID,
			"name":            acc.Name,
			"directory_url":   acc.DirectoryURL,
			"email":           acc.Email,
			"eab_kid":         acc.EABKID,
			"preferred_chain": acc.PreferredChain,
			"created_at":      acc.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (p *Platform) handleCreateACMEAccount(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Name           string `json:"name"`
		Preset         string `json:"preset"` // letsencrypt_staging, letsencrypt_prod, zerossl, google_trust, custom
		DirectoryURL   string `json:"directory_url"`
		Email          string `json:"email"`
		EABKID         string `json:"eab_kid"`
		EABHMACKey     string `json:"eab_hmac_key"`
		PreferredChain string `json:"preferred_chain"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}

	dirURL := strings.TrimSpace(req.DirectoryURL)
	switch req.Preset {
	case "letsencrypt_staging":
		dirURL = acmeclient.LetsEncryptStagingURL
	case "letsencrypt_prod":
		dirURL = acmeclient.LetsEncryptProductionURL
	case "zerossl":
		dirURL = acmeclient.ZeroSSLProductionURL
	case "google_trust":
		dirURL = acmeclient.GoogleTrustProductionURL
	}
	if req.Name == "" || dirURL == "" || req.Email == "" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.acme_account_fields_required")
		return
	}
	req.PreferredChain = strings.TrimSpace(req.PreferredChain)
	if len(req.PreferredChain) > 128 || strings.ContainsFunc(req.PreferredChain, unicode.IsControl) {
		p.fail(w, r, http.StatusBadRequest, "msg.api.preferred_chain_invalid")
		return
	}
	u, uErr := url.Parse(dirURL)
	if uErr != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil || u.Fragment != "" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.acme_directory_url_invalid")
		return
	}

	tenant, err := p.Repo.GetTenant(scope, scope.TenantID)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}

	_, keyPEM, err := pki.GenerateKeyPair("ECDSA-P256")
	if err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	defer acrypto.ZeroBytes(keyPEM)

	accID := store.NewUUID()
	sealedKey, err := p.Vault.SealTenantSecret(scope.TenantID, tenant.WrappedDEK, "acme_acc_key", accID, keyPEM)
	if err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}

	var sealedEAB *acrypto.SealedBlob
	if strings.TrimSpace(req.EABKID) != "" && strings.TrimSpace(req.EABHMACKey) != "" {
		cleaned := strings.TrimRight(strings.TrimSpace(req.EABHMACKey), "=")
		rawHMAC, decErr := base64.RawURLEncoding.DecodeString(cleaned)
		if decErr != nil {
			rawHMAC, decErr = base64.RawStdEncoding.DecodeString(cleaned)
		}
		if decErr != nil || len(rawHMAC) == 0 {
			p.fail(w, r, http.StatusBadRequest, "msg.api.eab_hmac_invalid")
			return
		}
		sealedEAB, err = p.Vault.SealTenantSecret(scope.TenantID, tenant.WrappedDEK, "acme_eab_hmac", accID, rawHMAC)
		acrypto.ZeroBytes(rawHMAC)
		if err != nil {
			p.failErr(w, r, http.StatusInternalServerError, err)
			return
		}
	}

	acc := &store.ACMEAccount{
		ID:               accID,
		TenantID:         scope.TenantID,
		Name:             strings.TrimSpace(req.Name),
		DirectoryURL:     dirURL,
		Email:            strings.TrimSpace(req.Email),
		EABKID:           strings.TrimSpace(req.EABKID),
		EABHMACSealed:    sealedEAB,
		AccountKeySealed: sealedKey,
		PreferredChain:   req.PreferredChain,
	}
	if err := p.Repo.SaveACMEAccount(scope, acc); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}

	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "acme.public_account_created", "acme_account", acc.ID, map[string]string{
		"name": acc.Name,
		"url":  acc.DirectoryURL,
	})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":            acc.ID,
		"name":          acc.Name,
		"directory_url": acc.DirectoryURL,
		"email":         acc.Email,
	})
}

func (p *Platform) handleDeleteACMEAccount(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	id := r.PathValue("id")
	acc, err := p.Repo.GetACMEAccount(scope, id)
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	// Deactivate at the CA first (RFC 8555 §7.3.6); an unreachable CA must not block removing the account here.
	details := map[string]string{"deactivated": "false"}
	if p.ACMEClient != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		dErr := p.ACMEClient.DeactivateAccount(ctx, scope, acc)
		cancel()
		if dErr == nil {
			details["deactivated"] = "true"
		} else {
			details["deactivation_error"] = dErr.Error()
		}
	}
	if err := p.Repo.DeleteACMEAccount(scope, id); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "acme.public_account_deleted", "acme_account", id, details)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "deactivated": details["deactivated"] == "true"})
}

var acmeProfileRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func (p *Platform) handleListACMEAccountProfiles(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	acc, err := p.Repo.GetACMEAccount(scope, r.PathValue("id"))
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	if p.ACMEClient == nil {
		writeJSON(w, http.StatusOK, map[string]any{"profiles": map[string]string{}})
		return
	}
	profiles, pErr := p.ACMEClient.FetchDirectoryProfiles(r.Context(), acc.DirectoryURL)
	if pErr != nil {
		writeJSON(w, http.StatusOK, map[string]any{"profiles": map[string]string{}, "error": pErr.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": profiles})
}

func (p *Platform) handleOrderPublicCertificate(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	if !p.Repo.IsPublicACMEEnabled() {
		p.fail(w, r, http.StatusServiceUnavailable, "msg.api.acme_module_disabled")
		return
	}
	var req struct {
		Name          string   `json:"name"`
		CommonName    string   `json:"common_name"`
		SANDNS        []string `json:"san_dns"`
		KeyAlgorithm  string   `json:"key_algorithm"`
		ACMEProfile   string   `json:"acme_profile"`
		ACMEAccountID string   `json:"acme_account_id"`
		DNSProviderID string   `json:"dns_provider_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	if req.Name == "" || req.CommonName == "" || req.ACMEAccountID == "" || req.DNSProviderID == "" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.order_fields_required")
		return
	}
	req.KeyAlgorithm = strings.TrimSpace(req.KeyAlgorithm)
	if req.KeyAlgorithm == "" {
		req.KeyAlgorithm = "ECDSA-P256"
	}
	if !keyAlgs[req.KeyAlgorithm] {
		p.fail(w, r, http.StatusBadRequest, "msg.api.key_algorithm_invalid", req.KeyAlgorithm)
		return
	}
	req.ACMEProfile = strings.TrimSpace(req.ACMEProfile)
	if req.ACMEProfile != "" && !acmeProfileRe.MatchString(req.ACMEProfile) {
		p.fail(w, r, http.StatusBadRequest, "msg.api.acme_profile_invalid", req.ACMEProfile)
		return
	}
	req.CommonName = strings.TrimSpace(req.CommonName)
	allNames := append([]string{req.CommonName}, req.SANDNS...)
	if len(allNames) > 100 {
		p.fail(w, r, http.StatusBadRequest, "msg.api.too_many_sans", 100)
		return
	}
	if !validHostname(req.CommonName, true) || !strings.Contains(strings.TrimPrefix(req.CommonName, "*."), ".") {
		p.fail(w, r, http.StatusBadRequest, "msg.api.san_invalid", req.CommonName)
		return
	}
	for i, san := range req.SANDNS {
		san = strings.TrimSpace(san)
		req.SANDNS[i] = san
		if !validHostname(san, true) || !strings.Contains(strings.TrimPrefix(san, "*."), ".") {
			p.fail(w, r, http.StatusBadRequest, "msg.api.san_invalid", san)
			return
		}
	}
	if wild, name := redundantWithWildcard(append([]string{req.CommonName}, req.SANDNS...)); wild != "" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.order_redundant_wildcard", name, wild)
		return
	}
	acc, err := p.Repo.GetACMEAccount(scope, req.ACMEAccountID)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	dp, err := p.Repo.GetDNSProvider(scope, req.DNSProviderID)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	if len(dp.AllowedDomains) > 0 {
		for _, dom := range append([]string{req.CommonName}, req.SANDNS...) {
			if !acmeserver.MatchesDomainPolicy(dom, dp.AllowedDomains) {
				p.fail(w, r, http.StatusForbidden, "msg.api.dns_provider_domain_forbidden", dom)
				return
			}
		}
	}

	// In the background: the order takes time (propagation, validation) and must not depend on the browser tab.
	tenantID, user, remote := scope.TenantID, claims.Username, r.RemoteAddr
	job, ok := p.jobs.tryStart(tenantID, "order", req.CommonName, func(ctx context.Context) (string, error) {
		// The certificate ID exists only at the end: collect the steps for its timeline until then.
		var steps []store.CertEvent
		ctx = acmeclient.WithProgress(ctx, func(code string, args map[string]string) {
			steps = append(steps, store.CertEvent{At: time.Now().UTC(), Code: code, Args: args})
		})
		cert, err := p.ACMEClient.RequestOrRenewPublicCertWithOptions(ctx, scope, tenantID, req.Name, req.CommonName, req.SANDNS, req.KeyAlgorithm, acc, dp, acmeclient.OrderOptions{
			Profile: req.ACMEProfile,
		})
		if err != nil {
			// A failed new order has no certificate timeline: its steps are kept in the audit entry.
			details := map[string]any{"error": err.Error(), "steps": steps}
			p.Audit.Record(tenantID, user, remote, "cert.public_acme_failed", "certificate", req.CommonName, details)
			p.Repo.SyncAudit()
			return "", err
		}
		p.Audit.Record(tenantID, user, remote, "cert.public_acme_issued", "certificate", cert.ID, map[string]string{
			"cn":       cert.CommonName,
			"provider": dp.ProviderCode,
			"profile":  req.ACMEProfile,
		})
		p.Repo.SyncAudit()
		for _, s := range steps {
			p.Repo.RecordCertEvent(tenantID, cert.ID, s.Code, s.Args)
		}
		return cert.ID, nil
	})
	if !ok {
		p.fail(w, r, http.StatusTooManyRequests, "msg.api.too_many_jobs")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": job.ID})
}

// agentInScope checks that credentials.agent_id names an agent of the caller's tenant.
func (p *Platform) agentInScope(scope store.AccessScope, creds json.RawMessage) bool {
	var c struct {
		AgentID string `json:"agent_id"`
	}
	if json.Unmarshal(creds, &c) != nil || c.AgentID == "" {
		return false
	}
	for _, a := range p.Repo.ListAgents(scope) {
		if a.ID == c.AgentID && a.TenantID == scope.TenantID {
			return true
		}
	}
	return false
}
