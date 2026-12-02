package api

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/acmeclient"
	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func (p *Platform) handleListDNSTemplates(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims) {
	writeJSON(w, http.StatusOK, acmeclient.GetProviderTemplates())
}

func (p *Platform) handleListDNSProviders(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	list := p.Repo.ListDNSProviders(scope)
	// Keine geheimen API-Tokens im Klartext über Listen-GET zurückgeben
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
			"propagation_timeout_seconds": item.PropagationTimeoutSeconds,
			"storage_mode":                encMode,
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
		PropagationTimeoutSeconds int             `json:"propagation_timeout_seconds"`
		Credentials               json.RawMessage `json:"credentials"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON-Format")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || req.ProviderCode == "" {
		writeError(w, http.StatusBadRequest, "Bezeichnung und Provider-Typ sind Pflichtfelder")
		return
	}

	// Vorab-Validierung aller Pflichtfelder des gewählten DNS-01-Treibers!
	if _, err := acmeclient.NewSolver(req.ProviderCode, req.Credentials); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	tenant, err := p.Repo.GetTenant(scope, scope.TenantID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	provID := store.NewUUID()
	sealedCreds, err := p.Vault.SealTenantSecret(scope.TenantID, tenant.WrappedDEK, "dns_creds", provID, req.Credentials)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.PropagationTimeoutSeconds <= 0 {
		req.PropagationTimeoutSeconds = 90
	}

	dp := &store.DNSProvider{
		ID:                        provID,
		TenantID:                  scope.TenantID,
		Name:                      req.Name,
		ProviderCode:              strings.ToLower(strings.TrimSpace(req.ProviderCode)),
		ChallengeAliasDomain:      strings.Trim(strings.ToLower(strings.TrimSpace(req.ChallengeAliasDomain)), "."),
		CredentialsSealed:         sealedCreds,
		PropagationTimeoutSeconds: req.PropagationTimeoutSeconds,
	}
	if err := p.Repo.SaveDNSProvider(scope, dp); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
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
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "dns.provider_deleted", "dns_provider", id, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (p *Platform) handleCheckCNAMEDelegation(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, _ store.AccessScope) {
	var req struct {
		Domain               string `json:"domain"`
		ChallengeAliasDomain string `json:"challenge_alias_domain"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil || strings.TrimSpace(req.Domain) == "" {
		writeError(w, http.StatusBadRequest, "Bitte eine gültige Domain (z. B. firma.ch) angeben")
		return
	}
	diag := acmeclient.CheckCNAMEDelegation(r.Context(), req.Domain, req.ChallengeAliasDomain)
	writeJSON(w, http.StatusOK, diag)
}

func (p *Platform) handleListACMEAccounts(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	list := p.Repo.ListACMEAccounts(scope)
	out := make([]map[string]any, 0, len(list))
	for _, acc := range list {
		out = append(out, map[string]any{
			"id":            acc.ID,
			"name":          acc.Name,
			"directory_url": acc.DirectoryURL,
			"email":         acc.Email,
			"eab_kid":       acc.EABKID,
			"created_at":    acc.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (p *Platform) handleCreateACMEAccount(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Name         string `json:"name"`
		Preset       string `json:"preset"` // letsencrypt_staging, letsencrypt_prod, zerossl, google_trust, custom
		DirectoryURL string `json:"directory_url"`
		Email        string `json:"email"`
		EABKID       string `json:"eab_kid"`
		EABHMACKey   string `json:"eab_hmac_key"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON-Format")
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
		writeError(w, http.StatusBadRequest, "Name, Kontakt-E-Mail und ACME Directory-URL sind erforderlich")
		return
	}

	tenant, err := p.Repo.GetTenant(scope, scope.TenantID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	_, keyPEM, err := pki.GenerateKeyPair("ECDSA-P256")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer acrypto.ZeroBytes(keyPEM)

	accID := store.NewUUID()
	sealedKey, err := p.Vault.SealTenantSecret(scope.TenantID, tenant.WrappedDEK, "acme_acc_key", accID, keyPEM)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var sealedEAB *acrypto.SealedBlob
	if strings.TrimSpace(req.EABKID) != "" && strings.TrimSpace(req.EABHMACKey) != "" {
		rawHMAC, decErr := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(req.EABHMACKey), "="))
		if decErr != nil {
			rawHMAC = []byte(strings.TrimSpace(req.EABHMACKey))
		}
		sealedEAB, err = p.Vault.SealTenantSecret(scope.TenantID, tenant.WrappedDEK, "acme_eab_hmac", accID, rawHMAC)
		acrypto.ZeroBytes(rawHMAC)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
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
	}
	if err := p.Repo.SaveACMEAccount(scope, acc); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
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
	if err := p.Repo.DeleteACMEAccount(scope, id); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "acme.public_account_deleted", "acme_account", id, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (p *Platform) handleOrderPublicCertificate(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	if !p.Repo.IsPublicACMEEnabled() {
		writeError(w, http.StatusServiceUnavailable, "Public ACME / DNS-01 module is disabled in System Settings")
		return
	}
	var req struct {
		Name          string   `json:"name"`
		CommonName    string   `json:"common_name"`
		SANDNS        []string `json:"san_dns"`
		KeyAlgorithm  string   `json:"key_algorithm"`
		ACMEAccountID string   `json:"acme_account_id"`
		DNSProviderID string   `json:"dns_provider_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON-Format")
		return
	}
	if req.Name == "" || req.CommonName == "" || req.ACMEAccountID == "" || req.DNSProviderID == "" {
		writeError(w, http.StatusBadRequest, "Bezeichnung, Domain (Common Name), ACME-Account und DNS-01-Provider sind erforderlich")
		return
	}
	acc, err := p.Repo.GetACMEAccount(scope, req.ACMEAccountID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	dp, err := p.Repo.GetDNSProvider(scope, req.DNSProviderID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	cert, err := p.ACMEClient.RequestOrRenewPublicCert(r.Context(), scope, scope.TenantID, req.Name, req.CommonName, req.SANDNS, req.KeyAlgorithm, acc, dp)
	if err != nil {
		p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "cert.public_acme_failed", "certificate", req.CommonName, map[string]string{"error": err.Error()})
		p.Repo.SyncAudit()
		writeError(w, http.StatusBadGateway, "ACME DNS-01 Ausstellung fehlgeschlagen: "+err.Error())
		return
	}

	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "cert.public_acme_issued", "certificate", cert.ID, map[string]string{
		"cn":       cert.CommonName,
		"provider": dp.ProviderCode,
	})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusCreated, scrubCert(cert))
}
