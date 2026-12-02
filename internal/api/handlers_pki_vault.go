package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/pki"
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
		writeError(w, http.StatusBadRequest, "Ungültiges JSON-Format")
		return
	}
	ca, err := p.PKI.ActivateExternalSubCA(scope, caID, req.CertPEM, req.ChainPEM)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "pki.external_subca_activated", "ca", ca.ID, map[string]string{"slug": ca.Slug})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, scrubCA(ca))
}

// --- Zertifikats-Tresor: Detailansicht, Auditierter Export (PEM & .pfx) & Fremd-Import ---

func (p *Platform) handleGetCertificateDetail(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	cert, err := p.Repo.GetCertificate(scope, r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":                cert.ID,
		"name":              cert.Name,
		"source_type":       cert.SourceType,
		"profile":           cert.Profile,
		"common_name":       cert.CommonName,
		"san_dns":           cert.SANDNS,
		"san_ips":           cert.SANIPs,
		"key_algorithm":     cert.KeyAlgorithm,
		"serial_number":     cert.SerialNumber,
		"thumbprint_sha256": cert.ThumbprintSHA256,
		"thumbprint_sha1":   cert.ThumbprintSHA1,
		"status":            cert.Status,
		"not_before":        cert.NotBefore,
		"not_after":         cert.NotAfter,
		"revoked_at":        cert.RevokedAt,
		"revocation_reason": cert.RevocationReason,
		"cert_pem":          cert.CertPEM,
		"chain_pem":         cert.ChainPEM,
		"has_private_key":   cert.PrivateKeySealed != nil,
	})
}

func (p *Platform) handleExportCertificate(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	cert, err := p.Repo.GetCertificate(scope, r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	var req struct {
		Format      string `json:"format"`       // pem_cert, pem_fullchain, pem_bundle, pfx
		PFXPassword string `json:"pfx_password"` // Pflicht bei format == "pfx"
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON-Format")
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

	case "pem_fullchain":
		writeJSON(w, http.StatusOK, map[string]string{
			"filename": safeName + ".fullchain.pem",
			"mime":     "application/x-pem-file",
			"data_b64": base64.StdEncoding.EncodeToString([]byte(cert.CertPEM + cert.ChainPEM)),
		})
		return

	case "pem_bundle", "pfx":
		// Strenge RBAC-Prüfung & verpflichtendes Audit-Log für Private-Key-Export!
		if !claims.HasPermission(scope.TenantID, auth.PermExportKey) {
			// Verweigerte Export-Versuche sind sicherheitsrelevant und werden protokolliert.
			p.Audit.Record(scope.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "cert.private_key_export_denied", "certificate", cert.ID, map[string]string{"format": req.Format})
			p.Repo.SyncAudit()
			writeError(w, http.StatusForbidden, "Export des privaten Schlüssels erfordert die Rolle PKIOperator oder TenantAdmin")
			return
		}
		if cert.PrivateKeySealed == nil {
			writeError(w, http.StatusBadRequest, "Für dieses Zertifikat ist kein privater Schlüssel im Tresor hinterlegt (z. B. ACME CSR-Signierung)")
			return
		}
		tenant, tErr := p.Repo.GetTenant(scope, cert.TenantID)
		if tErr != nil {
			writeError(w, http.StatusBadRequest, tErr.Error())
			return
		}
		privPEM, kErr := p.Vault.OpenTenantSecret(cert.TenantID, tenant.WrappedDEK, "cert_key", cert.ID, cert.PrivateKeySealed)
		if kErr != nil {
			writeError(w, http.StatusInternalServerError, "Entschlüsselung des Private Keys fehlgeschlagen: "+kErr.Error())
			return
		}
		defer acrypto.ZeroBytes(privPEM)

		p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "cert.private_key_exported", "certificate", cert.ID, map[string]string{
			"cn":     cert.CommonName,
			"format": req.Format,
		})
		p.Repo.SyncAudit()

		if req.Format == "pem_bundle" {
			combined := cert.CertPEM + cert.ChainPEM + "\n" + string(privPEM)
			writeJSON(w, http.StatusOK, map[string]string{
				"filename": safeName + ".bundle.pem",
				"mime":     "application/x-pem-file",
				"data_b64": base64.StdEncoding.EncodeToString([]byte(combined)),
			})
			return
		}

		pfxBytes, pErr := pki.ExportPKCS12(cert.CertPEM, cert.ChainPEM, string(privPEM), req.PFXPassword)
		if pErr != nil {
			writeError(w, http.StatusBadRequest, pErr.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"filename": safeName + ".pfx",
			"mime":     "application/x-pkcs12",
			"data_b64": base64.StdEncoding.EncodeToString(pfxBytes),
		})
		return

	default:
		writeError(w, http.StatusBadRequest, "Unbekanntes Exportformat (pem_cert, pem_fullchain, pem_bundle oder pfx)")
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
		writeError(w, http.StatusBadRequest, "Ungültiges JSON-Format")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "Bitte eine Bezeichnung für das importierte Zertifikat angeben")
		return
	}

	var pfxBytes []byte
	if strings.TrimSpace(req.PFXBase64) != "" {
		var err error
		pfxBytes, err = base64.StdEncoding.DecodeString(strings.TrimSpace(req.PFXBase64))
		if err != nil {
			writeError(w, http.StatusBadRequest, "Ungültige Base64-PFX-Daten")
			return
		}
	}

	cert, err := p.PKI.ImportCertificate(scope, scope.TenantID, req.Name, pfxBytes, req.PFXPassword, req.CertPEM, req.ChainPEM, req.KeyPEM)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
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
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "acme.eab_revoked", "eab_token", id, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (p *Platform) handleListCRLPublishers(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	writeJSON(w, http.StatusOK, scrubPublishers(p.Repo.ListPublishersByCA(scope, "")))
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
		writeError(w, http.StatusBadRequest, "Ungültiges JSON-Format")
		return
	}
	if req.CAID == "" || strings.TrimSpace(req.Name) == "" || req.PublisherType == "" {
		writeError(w, http.StatusBadRequest, "Issuing Sub-CA, Name und Publisher-Typ sind erforderlich")
		return
	}
	if _, err := p.Repo.GetCA(scope, req.CAID); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	pub := &store.CRLPublisher{
		TenantID:      scope.TenantID,
		CAID:          req.CAID,
		Name:          strings.TrimSpace(req.Name),
		PublisherType: req.PublisherType,
		Formats:       []string{"der", "pem", "json", "csv"},
		ConfigJSON:    req.Config,
		RelayAgentID:  strings.TrimSpace(req.RelayAgentID),
		Enabled:       true,
	}
	if err := p.Repo.SavePublisher(scope, pub); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "crl.publisher_created", "crl_publisher", pub.ID, map[string]string{
		"name": pub.Name,
		"type": pub.PublisherType,
	})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusCreated, scrubPublisher(pub))
}

func (p *Platform) handlePublishCRLNow(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	pub, err := p.Repo.GetPublisher(scope, r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	bundle, err := p.Revocation.RefreshCRL(pub.CAID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "CRL-Generierung fehlgeschlagen: "+err.Error())
		return
	}
	errs := p.Publishers.PublishAll(r.Context(), scope, pub.CAID, bundle)
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "crl.published_manual", "crl_publisher", pub.ID, map[string]int{"errors": len(errs)})
	p.Repo.SyncAudit()
	if len(errs) > 0 {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("CRL-Übertragung meldete Fehler: %v", errs[0]))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": "Sperrliste (DER, PEM, JSON, CSV) erfolgreich veröffentlicht"})
}

func (p *Platform) handleDeleteCRLPublisher(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	id := r.PathValue("id")
	if err := p.Repo.DeletePublisher(scope, id); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "crl.publisher_deleted", "crl_publisher", id, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
