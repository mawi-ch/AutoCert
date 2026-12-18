package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/agent"
	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/store"
	"github.com/mawi-ch/AutoCert/internal/version"
)

// agentView adds status information to an agent: when its mTLS client certificate expires, its jobs and
// whether it runs another version than the server.
type agentView struct {
	*store.Agent
	MTLSNotAfter *time.Time          `json:"mtls_not_after,omitempty"`
	Jobs         store.AgentJobCount `json:"jobs"`
	Outdated     bool                `json:"outdated"`
	// Updatable: an update to the server version can start now; otherwise UpdateHint says why not.
	Updatable   bool   `json:"updatable"`
	UpdateHint  string `json:"update_hint,omitempty"`
	UpdateError string `json:"update_error,omitempty"`
}

func (p *Platform) handleListAgents(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	notAfter := map[string]time.Time{}
	for _, c := range p.Repo.ListCertificates(scope) {
		if c.ManagedBy == "agent_mtls" && c.Status != "revoked" {
			notAfter[strings.ToUpper(c.ThumbprintSHA256)] = c.NotAfter
		}
	}
	jobs := p.Repo.AgentJobCounts(scope)
	agents := scrubAgents(p.Repo.ListAgents(scope))
	out := make([]agentView, 0, len(agents))
	for _, a := range agents {
		v := agentView{Agent: a, Jobs: jobs[a.ID], Outdated: a.Version != "" && a.Version != version.Version}
		p.describeAgentUpdate(&v, i18n.FromRequest(r))
		if t, ok := notAfter[strings.ToUpper(a.MTLSCertThumbprint)]; ok {
			v.MTLSNotAfter = &t
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

func (p *Platform) handleCreateAgent(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Name        string `json:"name"`
		Hostname    string `json:"hostname"`
		OSArch      string `json:"os_arch"` // windows/amd64 or linux/amd64
		IsSiteRelay bool   `json:"is_site_relay"`
		IssuingCAID string `json:"issuing_ca_id"` // Optional: issues an mTLS client certificate right away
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
	// Without a client certificate an agent cannot authenticate – issuing one is therefore mandatory.
	if strings.TrimSpace(req.IssuingCAID) == "" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.agent_ca_required")
		return
	}

	agentID := store.NewUUID()
	// The agent talks exclusively to the mTLS agent listener (default :8446) – not to the ACME port.
	agentAddr := p.Cfg.AgentListenAddr
	if strings.TrimSpace(agentAddr) == "" {
		agentAddr = ":8446"
	}
	_, agentPort, portErr := net.SplitHostPort(agentAddr)
	if portErr != nil || agentPort == "" {
		agentPort = "8446"
	}
	enrollURL := "https://" + net.JoinHostPort(p.Cfg.BaseDomain, agentPort)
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
		cert.ManagedBy = "agent_mtls"
		_ = p.Repo.SaveCertificate(scope, cert)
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
	caChainPEM = p.agentTrustBundle(caChainPEM)

	ag := &store.Agent{
		ID:                 agentID,
		TenantID:           scope.TenantID,
		Name:               strings.TrimSpace(req.Name),
		Hostname:           strings.TrimSpace(req.Hostname),
		OSArch:             req.OSArch,
		IsSiteRelay:        req.IsSiteRelay,
		IssuingCAID:        strings.TrimSpace(req.IssuingCAID),
		MTLSCertThumbprint: mtlsThumb,
		Status:             "pending",
	}
	if err := p.Repo.SaveAgent(scope, ag); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}

	winScript, linuxScript := agentInstallScriptsForArch(ag.Name, enrollURL, ag.ID, ag.OSArch, certPEM, keyPEM, caChainPEM)
	compose := agentComposeFileForArch(ag.Name, enrollURL, ag.ID, ag.OSArch, certPEM, keyPEM, caChainPEM)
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
	ag, err := p.Repo.GetAgent(scope, id)
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	// Revoke active/pending mTLS client certificates bound to this agent (cessationOfOperation = 5).
	casToRefresh := map[string]bool{}
	for _, c := range p.Repo.ListCertificates(scope) {
		if c.Status == "revoked" {
			continue
		}
		matchActive := ag.MTLSCertThumbprint != "" && strings.EqualFold(c.ThumbprintSHA256, ag.MTLSCertThumbprint)
		matchNext := ag.NextMTLSCertThumbprint != "" && strings.EqualFold(c.ThumbprintSHA256, ag.NextMTLSCertThumbprint)
		if matchActive || matchNext {
			if p.PKI != nil {
				_, _ = p.PKI.RevokeCertificate(scope, c.ID, 5)
			} else {
				c.Status = "revoked"
				_ = p.Repo.SaveCertificate(scope, c)
			}
			if c.IssuingCAID != "" {
				casToRefresh[c.IssuingCAID] = true
			}
		}
	}
	if p.Revocation != nil {
		for caID := range casToRefresh {
			_, _ = p.Revocation.RefreshCRL(caID)
		}
	}
	if err := p.Repo.DeleteAgent(scope, id); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "agent.deleted", "agent", id, map[string]string{"name": ag.Name})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (p *Platform) handleDownloadAgentBinary(w http.ResponseWriter, r *http.Request) {
	file := r.PathValue("file")
	allowed := map[string]string{
		"autocert-agent-windows-amd64.exe": "application/vnd.microsoft.portable-executable",
		"autocert-agent-linux-amd64":       "application/octet-stream",
		"autocert-agent-linux-arm64":       "application/octet-stream",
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
	w.Header().Set("Cache-Control", "no-store")
	http.ServeFile(w, r, fullPath)
}

// iisSitesWait bounds how long the request waits for the agent's next poll (default interval 20 s).
var iisSitesWait = 90 * time.Second

// handleListIISSites asks a Windows agent for the HTTPS bindings of its IIS sites, to choose them for an
// agent_windows_iis target. The agent answers through its normal job queue.
func (p *Platform) handleListIISSites(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	ag, err := p.Repo.GetAgent(scope, r.PathValue("id"))
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	if !strings.HasPrefix(ag.OSArch, "windows") {
		p.fail(w, r, http.StatusBadRequest, "msg.api.iis_sites_not_windows", ag.Name)
		return
	}
	job := &store.AgentJob{TenantID: ag.TenantID, AgentID: ag.ID, JobType: "iis_sites"}
	if err := p.Repo.EnqueueAgentJob(scope, job); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	deadline := time.NewTimer(iisSitesWait)
	defer deadline.Stop()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-deadline.C:
			p.fail(w, r, http.StatusGatewayTimeout, "msg.api.iis_sites_timeout", ag.Name)
			return
		case <-tick.C:
		}
		j, err := p.Repo.GetAgentJob(scope, job.ID)
		if err != nil {
			p.failErr(w, r, http.StatusInternalServerError, err)
			return
		}
		switch j.State {
		case "completed":
			var sites []agent.IISBinding
			if err := json.Unmarshal([]byte(j.ResultMessage), &sites); err != nil {
				p.fail(w, r, http.StatusBadGateway, "msg.api.iis_sites_failed", err.Error())
				return
			}
			writeJSON(w, http.StatusOK, sites)
			return
		case "failed", "expired":
			p.fail(w, r, http.StatusBadGateway, "msg.api.iis_sites_failed", j.ResultMessage)
			return
		}
	}
}
