package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/modules"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func (p *Platform) handleListTargets(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	writeJSON(w, http.StatusOK, scrubTargets(p.Repo.ListTargets(scope)))
}

func (p *Platform) handleCreateTarget(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Name           string          `json:"name"`
		ConnectorType  string          `json:"connector_type"`
		ExecutionMode  string          `json:"execution_mode"`
		AgentID        string          `json:"agent_id"`
		AssignedCertID string          `json:"assigned_cert_id"`
		Config         json.RawMessage `json:"config"`
		Credentials    json.RawMessage `json:"credentials"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	if strings.TrimSpace(req.ExecutionMode) == "" {
		req.ExecutionMode = "direct"
	}
	if id, ok := modules.IDFromCode(req.ConnectorType); ok {
		m, active := modules.Lookup(modules.KindTarget, id)
		if !active {
			p.fail(w, r, http.StatusBadRequest, "msg.api.module_not_active", id)
			return
		}
		if req.ExecutionMode != "direct" && req.ExecutionMode != "site_relay" {
			p.fail(w, r, http.StatusBadRequest, "msg.api.module_direct_only")
			return
		}
		cfg, err1 := modules.Values(req.Config)
		cred, err2 := modules.Values(req.Credentials)
		if err := errors.Join(err1, err2); err != nil {
			p.failErr(w, r, http.StatusBadRequest, err)
			return
		}
		if err := m.CheckRequired(cred, cfg); err != nil {
			p.failErr(w, r, http.StatusBadRequest, err)
			return
		}
	} else if (req.ExecutionMode == "direct" || req.ExecutionMode == "site_relay") && p.Deploy != nil {
		if conn, ok := p.Deploy.GetConnector(req.ConnectorType); ok {
			if err := conn.ValidateConfig(req.Config); err != nil {
				p.failErr(w, r, http.StatusBadRequest, err)
				return
			}
		}
	}
	tenant, err := p.Repo.GetTenant(scope, scope.TenantID)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	if certID := strings.TrimSpace(req.AssignedCertID); certID != "" {
		if _, err := p.Repo.GetCertificate(scope, certID); err != nil {
			p.failErr(w, r, http.StatusBadRequest, err)
			return
		}
	}
	agentID := strings.TrimSpace(req.AgentID)
	if req.ExecutionMode == "site_relay" || req.ExecutionMode == "agent_local" {
		if agentID == "" {
			p.fail(w, r, http.StatusBadRequest, "msg.deploy.agent_required")
			return
		}
	}
	if agentID != "" {
		ag, err := p.Repo.GetAgent(scope, agentID)
		if err != nil {
			p.failErr(w, r, http.StatusBadRequest, err)
			return
		}
		if req.ExecutionMode == "site_relay" && !ag.IsSiteRelay {
			p.fail(w, r, http.StatusBadRequest, "msg.api.relay_agent_required")
			return
		}
	}
	tgID := store.NewUUID()
	var sealedCreds *acrypto.SealedBlob
	if len(req.Credentials) > 0 && string(req.Credentials) != "{}" {
		sealedCreds, err = p.Vault.SealTenantSecret(scope.TenantID, tenant.WrappedDEK, "target_cred", tgID, req.Credentials)
		if err != nil {
			p.failErr(w, r, http.StatusInternalServerError, err)
			return
		}
	}
	tg := &store.Target{
		ID:                tgID,
		TenantID:          scope.TenantID,
		Name:              req.Name,
		ConnectorType:     req.ConnectorType,
		ExecutionMode:     req.ExecutionMode,
		AgentID:           req.AgentID,
		ConfigJSON:        req.Config,
		CredentialsSealed: sealedCreds,
		AssignedCertID:    req.AssignedCertID,
		Enabled:           true,
	}
	if other := p.iisBindingConflict(scope, tg); other != "" {
		p.fail(w, r, http.StatusConflict, "msg.api.iis_binding_conflict", other)
		return
	}
	if err := p.Repo.SaveTarget(scope, tg); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "target.created", "target", tg.ID, map[string]string{"type": tg.ConnectorType, "mode": tg.ExecutionMode})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusCreated, scrubTarget(tg))
}

func (p *Platform) handleDeployTarget(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	res, err := p.Deploy.DeployToTarget(r.Context(), scope, r.PathValue("id"))
	p.Repo.SyncAudit()
	if p.Scheduler != nil {
		p.Scheduler.ReportDeploy(r.Context(), scope, r.PathValue("id"), err)
	}
	if err != nil {
		p.failErr(w, r, http.StatusBadGateway, err)
		return
	}
	res.Message = res.Text(i18n.FromRequest(r))
	writeJSON(w, http.StatusOK, res)
}
func (p *Platform) handleDeleteTarget(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	id := r.PathValue("id")
	if err := p.Repo.DeleteTarget(scope, id); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "target.deleted", "target", id, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (p *Platform) handleAssignTargetCert(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	tg, err := p.Repo.GetTarget(scope, r.PathValue("id"))
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	var req struct {
		AssignedCertID string `json:"assigned_cert_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	if req.AssignedCertID != "" {
		if _, cErr := p.Repo.GetCertificate(scope, req.AssignedCertID); cErr != nil {
			p.failErr(w, r, http.StatusBadRequest, cErr)
			return
		}
	}
	tg.AssignedCertID = req.AssignedCertID
	if other := p.iisBindingConflict(scope, tg); other != "" {
		p.fail(w, r, http.StatusConflict, "msg.api.iis_binding_conflict", other)
		return
	}
	if err := p.Repo.SaveTarget(scope, tg); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "target.cert_assigned", "target", tg.ID, map[string]string{"cert_id": req.AssignedCertID})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, scrubTarget(tg))
}

// --- Agenten & Site-Relay 1-Klick-Onboarding ---

// iisNonSNIKey identifies the http.sys binding an IIS target writes when it has no host header: without SNI all sites on
// one server share the binding 0.0.0.0:port and therefore one certificate. Returns "" for SNI bindings and other targets.
func iisNonSNIKey(tg *store.Target) string {
	var cfg struct {
		Role       string `json:"role"`
		Host       string `json:"host"`
		HostHeader string `json:"host_header"`
		Port       int    `json:"port"`
		IISPort    int    `json:"iis_port"`
	}
	if json.Unmarshal(tg.ConfigJSON, &cfg) != nil || strings.TrimSpace(cfg.HostHeader) != "" {
		return ""
	}
	switch {
	case tg.ConnectorType == "agent_windows_iis" && tg.AgentID != "":
		return fmt.Sprintf("agent:%s:%d", tg.AgentID, defaultPort(cfg.Port))
	case tg.ConnectorType == "winrm" && cfg.Role == "iis":
		return fmt.Sprintf("winrm:%s:%d", strings.ToLower(strings.TrimSpace(cfg.Host)), defaultPort(cfg.IISPort))
	}
	return ""
}

func defaultPort(p int) int {
	if p <= 0 || p > 65535 {
		return 443
	}
	return p
}

// iisBindingConflict returns the name of another enabled target that shares tg's non-SNI binding with a different
// certificate: each deployment would overwrite the other's certificate.
func (p *Platform) iisBindingConflict(scope store.AccessScope, tg *store.Target) string {
	key := iisNonSNIKey(tg)
	if key == "" || tg.AssignedCertID == "" {
		return ""
	}
	for _, other := range p.Repo.ListTargets(scope) {
		if other.ID != tg.ID && other.Enabled && other.TenantID == tg.TenantID && other.AssignedCertID != "" &&
			other.AssignedCertID != tg.AssignedCertID && iisNonSNIKey(other) == key {
			return other.Name
		}
	}
	return ""
}
