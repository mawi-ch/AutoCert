package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func (p *Platform) handleListAgents(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	writeJSON(w, http.StatusOK, scrubAgents(p.Repo.ListAgents(scope)))
}

func (p *Platform) handleCreateAgent(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Name        string `json:"name"`
		Hostname    string `json:"hostname"`
		OSArch      string `json:"os_arch"` // windows/amd64 oder linux/amd64
		IsSiteRelay bool   `json:"is_site_relay"`
		IssuingCAID string `json:"issuing_ca_id"` // Optional: stellt sofort ein mTLS-Client-Zertifikat aus
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.agent_name_required")
		return
	}
	if req.OSArch == "" {
		req.OSArch = "windows/amd64"
	}
	// Ohne Client-Zertifikat kann sich ein Agent nicht authentisieren – die Ausstellung ist daher Pflicht.
	if strings.TrimSpace(req.IssuingCAID) == "" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.agent_ca_required")
		return
	}

	agentID := store.NewUUID()
	// Der Agent spricht ausschliesslich den mTLS-Agent-Listener (Standard :8446) an – nicht den ACME-Port.
	agentAddr := p.Cfg.AgentListenAddr
	if strings.TrimSpace(agentAddr) == "" {
		agentAddr = ":8446"
	}
	enrollURL := fmt.Sprintf("https://%s%s", p.Cfg.BaseDomain, agentAddr)
	var mtlsThumb, certPEM, keyPEM, caChainPEM string

	if strings.TrimSpace(req.IssuingCAID) != "" {
		cn := req.Hostname
		if cn == "" {
			cn = store.NormalizeSlug(req.Name) + ".agent.intern"
		}
		cert, err := p.PKI.IssueCertificate(scope, scope.TenantID, req.IssuingCAID, "Agent mTLS: "+req.Name, "tls_client", cn, []string{cn}, nil, "ECDSA-P256", 365)
		if err != nil {
			p.fail(w, r, http.StatusBadRequest, "msg.api.agent_cert_failed", err)
			return
		}
		tenant, tErr := p.Repo.GetTenant(scope, scope.TenantID)
		if tErr == nil && cert.PrivateKeySealed != nil {
			if rawKey, kErr := p.Vault.OpenTenantSecret(scope.TenantID, tenant.WrappedDEK, "cert_key", cert.ID, cert.PrivateKeySealed); kErr == nil {
				keyPEM = string(rawKey)
				acrypto.ZeroBytes(rawKey)
			}
		}
		mtlsThumb = cert.ThumbprintSHA256
		certPEM = cert.CertPEM
		caChainPEM = cert.ChainPEM
	}
	// Der Agent prüft den Server mit ca.crt; Port 8446 meldet sich mit dem Server-TLS-Zertifikat, nicht mit der
	// Mandanten-CA. Deshalb gehört es mit hinein.
	// shortcut: wird das Server-Zertifikat ersetzt (neue Basis-Domain, eigenes Zertifikat), braucht der Agent ein neues ca.crt.
	if serverPEM, rErr := os.ReadFile(p.Cfg.TLSCertFile); rErr == nil && strings.Contains(string(serverPEM), "BEGIN CERTIFICATE") {
		caChainPEM = strings.TrimSpace(caChainPEM+"\n"+string(serverPEM)) + "\n"
	}

	ag := &store.Agent{
		ID:                 agentID,
		TenantID:           scope.TenantID,
		Name:               strings.TrimSpace(req.Name),
		Hostname:           strings.TrimSpace(req.Hostname),
		OSArch:             req.OSArch,
		IsSiteRelay:        req.IsSiteRelay,
		MTLSCertThumbprint: mtlsThumb,
		Status:             "pending",
	}
	if err := p.Repo.SaveAgent(scope, ag); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}

	winScript, linuxScript := agentInstallScripts(ag.Name, enrollURL, ag.ID, certPEM, keyPEM, caChainPEM)
	compose := agentComposeFile(ag.Name, enrollURL, ag.ID, certPEM, keyPEM, caChainPEM)
	winCmd := "powershell -ExecutionPolicy Bypass -File .\\install-agent.ps1"
	linuxCmd := "sudo sh ./install-agent.sh"

	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "agent.created", "agent", ag.ID, map[string]any{
		"name":          ag.Name,
		"is_site_relay": ag.IsSiteRelay,
		"mtls_issued":   mtlsThumb != "",
	})
	p.Repo.SyncAudit()

	writeJSON(w, http.StatusCreated, map[string]any{
		"agent":           ag,
		"enroll_url":      enrollURL,
		"windows_command": winCmd,
		"linux_command":   linuxCmd,
		"windows_script":  winScript,
		"linux_script":    linuxScript,
		"docker_compose":  compose,
		"mtls_cert_pem":   certPEM,
		"mtls_key_pem":    keyPEM,
		"mtls_chain_pem":  caChainPEM,
	})
}

func (p *Platform) handleDeleteAgent(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	id := r.PathValue("id")
	if err := p.Repo.DeleteAgent(scope, id); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "agent.deleted", "agent", id, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (p *Platform) handleDownloadAgentBinary(w http.ResponseWriter, r *http.Request) {
	file := r.PathValue("file")
	allowed := map[string]string{
		"autocert-agent-windows-amd64.exe": "application/vnd.microsoft.portable-executable",
		"autocert-agent-linux-amd64":       "application/octet-stream",
	}
	contentType, ok := allowed[file]
	if !ok {
		p.fail(w, r, http.StatusNotFound, "msg.api.agent_binary_unknown")
		return
	}
	fullPath := filepath.Join("/opt/autocert/releases", file)
	info, err := os.Stat(fullPath)
	if err != nil || info.IsDir() {
		p.fail(w, r, http.StatusNotFound, "msg.api.agent_binary_missing", fullPath)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, file))
	http.ServeFile(w, r, fullPath)
}
