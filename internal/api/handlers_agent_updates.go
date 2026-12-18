package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"time"

	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/store"
	"github.com/mawi-ch/AutoCert/internal/updater"
)

// AgentReleaseImportPath takes an offline release import; MaxReleaseImport bounds it (agent-release.json plus
// three agent binaries of about 20 MB). The server raises its global body limit for this path only.
const (
	AgentReleaseImportPath = "/api/v1/system/agent-release/import"
	MaxReleaseImport       = 128 << 20
)

// describeAgentUpdate fills the update fields of the agent list in the caller's language.
func (p *Platform) describeAgentUpdate(v *agentView, lang i18n.Lang) {
	if u := v.Agent.Update; u != nil && u.State == "failed" && u.Text != nil {
		v.UpdateError = u.Text.String(lang)
	}
	if !v.Outdated {
		return
	}
	if p.AgentReleases == nil {
		v.UpdateHint = i18n.T(lang, "msg.agentupdate.disabled")
		return
	}
	version := p.AgentReleases.Version()
	if reason := store.AgentUpdateBlocker(v.Agent, version); reason != "" {
		v.UpdateHint = i18n.T(lang, reason)
		return
	}
	if !p.AgentReleases.Status().KeyConfigured {
		v.UpdateHint = i18n.T(lang, "msg.agentrelease.no_key")
		return
	}
	if _, ok := p.AgentReleases.Release(); !ok {
		v.UpdateHint = i18n.T(lang, "msg.agentupdate.no_release", version)
		return
	}
	v.Updatable = true
}

// GET /api/v1/system/agent-release – which signed agent release the server provides.
func (p *Platform) handleAgentReleaseStatus(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if !p.agentReleaseAdmin(w, r, claims) {
		return
	}
	writeJSON(w, http.StatusOK, p.AgentReleases.Status())
}

// POST /api/v1/system/agent-release/fetch – download the release of the server version from GitHub.
func (p *Platform) handleAgentReleaseFetch(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if !p.agentReleaseAdmin(w, r, claims) {
		return
	}
	if _, err := p.AgentReleases.Fetch(r.Context()); err != nil {
		p.failErr(w, r, http.StatusBadGateway, err)
		return
	}
	p.Audit.Record("", claims.Username, auth.ExtractRemoteIP(r).String(), "agent_release.fetched", "agent_release", p.AgentReleases.Version(), nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, p.AgentReleases.Status())
}

// POST /api/v1/system/agent-release/import – multipart upload of agent-release.json and the agent binaries of an
// official release, for servers without internet access. The files are verified like a download.
func (p *Platform) handleAgentReleaseImport(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if !p.agentReleaseAdmin(w, r, claims) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxReleaseImport)
	mr, err := r.MultipartReader()
	if err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.agent_release_upload")
		return
	}
	files := map[string][]byte{}
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			p.fail(w, r, http.StatusBadRequest, "msg.api.agent_release_upload")
			return
		}
		name := filepath.Base(part.FileName())
		if part.FormName() != "files" || !releaseFileName(name) || files[name] != nil {
			p.fail(w, r, http.StatusBadRequest, "msg.api.agent_release_file", name)
			return
		}
		data, err := io.ReadAll(part)
		if err != nil {
			p.fail(w, r, http.StatusRequestEntityTooLarge, "msg.api.agent_release_upload")
			return
		}
		files[name] = data
	}
	if _, err := p.AgentReleases.Import(files); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record("", claims.Username, auth.ExtractRemoteIP(r).String(), "agent_release.imported", "agent_release", p.AgentReleases.Version(), nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, p.AgentReleases.Status())
}

func releaseFileName(name string) bool {
	if name == updater.ReleaseSetFile {
		return true
	}
	for _, osArch := range []string{"windows/amd64", "linux/amd64", "linux/arm64"} {
		if f, _ := updater.AgentFileName(osArch); f == name {
			return true
		}
	}
	return false
}

func (p *Platform) agentReleaseAdmin(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) bool {
	if claims.GlobalRole != "GlobalSuperAdmin" {
		p.fail(w, r, http.StatusForbidden, "msg.api.agent_release_superadmin_only")
		return false
	}
	if p.AgentReleases == nil {
		p.fail(w, r, http.StatusServiceUnavailable, "msg.agentupdate.disabled")
		return false
	}
	return true
}

// GET /agent/v1/{agentID}/release/{file} (mTLS) – the verified binary for the calling agent's own platform.
func (p *Platform) handleAgentReleaseDownload(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("agentID")
	ag, err := p.Repo.GetAgent(store.AccessScope{IsSuperAdmin: true, Actor: "agent:" + agentID}, agentID)
	if err != nil || p.AgentReleases == nil {
		p.fail(w, r, http.StatusNotFound, "msg.api.agent_binary_unknown")
		return
	}
	want, ok := updater.AgentFileName(ag.OSArch)
	path, found := p.AgentReleases.Path(ag.OSArch)
	if !ok || !found || r.PathValue("file") != want {
		p.fail(w, r, http.StatusNotFound, "msg.api.agent_binary_unknown")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeFile(w, r, path)
}

// POST /api/v1/agents/{id}/update – start the update of one agent to the server version.
func (p *Platform) handleUpdateAgent(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	if p.AgentReleases == nil {
		p.fail(w, r, http.StatusServiceUnavailable, "msg.agentupdate.disabled")
		return
	}
	ag, err := p.Repo.GetAgent(scope, r.PathValue("id"))
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	if err := p.requestAgentUpdate(r, claims, scope, ag); err != nil {
		p.failErr(w, r, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "queued"})
}

// POST /api/v1/agents/update-all – start the update of every agent of the tenant that can be updated now. The
// agents install it at their next poll; there is no window ordering for a manual request.
func (p *Platform) handleUpdateAllAgents(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	if p.AgentReleases == nil {
		p.fail(w, r, http.StatusServiceUnavailable, "msg.agentupdate.disabled")
		return
	}
	started, skipped := 0, 0
	for _, ag := range p.Repo.ListAgents(scope) {
		if store.AgentUpdateBlocker(ag, p.AgentReleases.Version()) != "" {
			continue // up to date, offline, container …: not counted as a failure
		}
		if err := p.requestAgentUpdate(r, claims, scope, ag); err != nil {
			skipped++
			continue
		}
		started++
	}
	writeJSON(w, http.StatusOK, map[string]int{"started": started, "skipped": skipped})
}

func (p *Platform) requestAgentUpdate(r *http.Request, claims *auth.SessionClaims, scope store.AccessScope, ag *store.Agent) error {
	if reason := store.AgentUpdateBlocker(ag, p.AgentReleases.Version()); reason != "" {
		return i18n.New(reason)
	}
	if _, ok := p.AgentReleases.Release(); !ok {
		return i18n.New("msg.agentupdate.no_release", p.AgentReleases.Version())
	}
	version := p.AgentReleases.Version()
	if err := p.Repo.EnqueueAgentUpdate(scope, ag.ID, version, p.AgentReleases.Payload); err != nil {
		return err
	}
	p.Audit.Record(ag.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "agent.update_requested", "agent", ag.ID, map[string]any{
		"version": version, "from": ag.Version, "trigger": "manual",
	})
	p.Repo.SyncAudit()
	return nil
}

// agentUpdateSettings is the update policy of a tenant as the agents page shows and edits it.
type agentUpdateSettings struct {
	Policy        string `json:"policy"`
	WindowStart   string `json:"window_start"`
	WindowHours   int    `json:"window_hours"`
	ServerVersion string `json:"server_version"`
	ReleaseReady  bool   `json:"release_ready"`
	ServerTime    string `json:"server_time"` // the window is in server time; shown so the admin can relate it
}

func (p *Platform) agentUpdateSettingsOf(t *store.Tenant) agentUpdateSettings {
	s := agentUpdateSettings{
		Policy:      store.NormalizeAgentUpdatePolicy(t.AgentUpdatePolicy),
		WindowStart: t.AgentUpdateWindowStart,
		WindowHours: t.AgentUpdateWindowHours,
		ServerTime:  time.Now().Format("15:04 MST"),
	}
	if p.AgentReleases != nil {
		s.ServerVersion = p.AgentReleases.Version()
		_, s.ReleaseReady = p.AgentReleases.Release()
	}
	return s
}

// GET /api/v1/agent-updates – update policy of the selected tenant.
func (p *Platform) handleGetAgentUpdateSettings(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	t, err := p.Repo.GetTenant(scope, scope.TenantID)
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, p.agentUpdateSettingsOf(t))
}

// PUT /api/v1/agent-updates – change the update policy of the selected tenant.
func (p *Platform) handleSetAgentUpdateSettings(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Policy      string `json:"policy"`
		WindowStart string `json:"window_start"`
		WindowHours int    `json:"window_hours"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	if err := p.Repo.SetTenantAgentUpdates(scope, scope.TenantID, req.Policy, req.WindowStart, req.WindowHours); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "tenant.agent_updates_changed", "tenant", scope.TenantID, req)
	p.Repo.SyncAudit()
	t, err := p.Repo.GetTenant(scope, scope.TenantID)
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, p.agentUpdateSettingsOf(t))
}
