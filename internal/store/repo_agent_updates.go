package store

import (
	"strconv"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/updater"
)

// Agent update policies of a tenant.
const (
	AgentUpdateManual = "manual" // only on request (button per agent or "update all")
	AgentUpdateWindow = "window" // automatically within the tenant's maintenance window, one agent at a time
)

// agentUpdateTimeout is how long an update may take until the agent reports the new version.
const agentUpdateTimeout = 20 * time.Minute

// NormalizeAgentUpdatePolicy maps stored values to a known policy; older data used "maintenance_window" without a
// window, which never did anything, so it becomes manual.
func NormalizeAgentUpdatePolicy(p string) string {
	if p == AgentUpdateWindow {
		return p
	}
	return AgentUpdateManual
}

// ParseUpdateWindowStart parses "HH:MM" into minutes after midnight.
func ParseUpdateWindowStart(s string) (int, bool) {
	h, m, ok := strings.Cut(s, ":")
	if !ok || len(h) != 2 || len(m) != 2 {
		return 0, false
	}
	hh, err1 := strconv.Atoi(h)
	mm, err2 := strconv.Atoi(m)
	if err1 != nil || err2 != nil || hh < 0 || hh > 23 || mm < 0 || mm > 59 {
		return 0, false
	}
	return hh*60 + mm, true
}

// InUpdateWindow reports whether now (server time) lies in the tenant's window and returns the window start, so
// callers can tell attempts of this window from earlier ones. Windows may span midnight.
func (t *Tenant) InUpdateWindow(now time.Time) (time.Time, bool) {
	if NormalizeAgentUpdatePolicy(t.AgentUpdatePolicy) != AgentUpdateWindow || t.AgentUpdateWindowHours <= 0 {
		return time.Time{}, false
	}
	startMin, ok := ParseUpdateWindowStart(t.AgentUpdateWindowStart)
	if !ok {
		return time.Time{}, false
	}
	length := time.Duration(t.AgentUpdateWindowHours) * time.Hour
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	for _, d := range []int{0, -1} { // today's window, or yesterday's that runs past midnight
		start := day.AddDate(0, 0, d).Add(time.Duration(startMin) * time.Minute)
		if !now.Before(start) && now.Before(start.Add(length)) {
			return start, true
		}
	}
	return time.Time{}, false
}

// SetTenantAgentUpdates stores the update policy and window of a tenant.
func (r *Repository) SetTenantAgentUpdates(scope AccessScope, tenantID, policy, windowStart string, windowHours int) error {
	if err := AssertScope(scope, tenantID); err != nil {
		return err
	}
	if policy != AgentUpdateManual && policy != AgentUpdateWindow {
		return i18n.New("msg.store.agent_update_policy")
	}
	if policy == AgentUpdateWindow {
		if _, ok := ParseUpdateWindowStart(windowStart); !ok || windowHours < 1 || windowHours > 12 {
			return i18n.New("msg.store.agent_update_window")
		}
	} else {
		windowStart, windowHours = "", 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.state.Tenants[tenantID]
	if !ok {
		return i18n.New("msg.store.tenant_not_found")
	}
	t.AgentUpdatePolicy, t.AgentUpdateWindowStart, t.AgentUpdateWindowHours = policy, windowStart, windowHours
	return r.persistLocked()
}

// AgentUpdateBlocker says why an agent cannot be updated to version, or "" if it can. The reason is a message key.
func AgentUpdateBlocker(a *Agent, version string) string {
	switch {
	case a.Container:
		return "msg.agentupdate.container"
	case a.Status != "online":
		return "msg.agentupdate.offline"
	case a.Version == "" || a.OSArch == "":
		return "msg.agentupdate.unknown_version"
	case !updater.Newer(version, a.Version):
		return "msg.agentupdate.current"
	case a.Update != nil && a.Update.State == "pending" && a.Update.Version == version:
		return "msg.agentupdate.running"
	}
	return ""
}

// EnqueueAgentUpdate queues an agent_update job that brings the agent to version. payload returns the signed
// release manifest for the agent's os/arch (false: the release has no binary for it).
func (r *Repository) EnqueueAgentUpdate(scope AccessScope, agentID, version string, payload func(osArch, agentID string) ([]byte, bool)) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.state.Agents[agentID]
	if !ok || AssertScope(scope, a.TenantID) != nil {
		return i18n.New("msg.store.agent_not_found")
	}
	if reason := AgentUpdateBlocker(a, version); reason != "" {
		return i18n.New(reason)
	}
	body, ok := payload(a.OSArch, a.ID)
	if !ok {
		return i18n.New("msg.agentupdate.no_binary", a.OSArch)
	}
	t, ok := r.state.Tenants[a.TenantID]
	if !ok {
		return i18n.New("msg.store.job_tenant_not_found")
	}
	now := time.Now().UTC()
	job := &AgentJob{ID: NewUUID(), TenantID: a.TenantID, AgentID: a.ID, JobType: "agent_update", State: "queued", CreatedAt: now}
	if r.vault != nil {
		// The manifest holds no secret, but every job payload is sealed alike at rest.
		sealed, err := r.vault.SealTenantSecret(a.TenantID, t.WrappedDEK, "agent_job", job.ID, body)
		if err != nil {
			return err
		}
		job.PayloadSealed = sealed
	} else {
		job.PayloadJSON = body
	}
	r.state.AgentJobs[job.ID] = job
	a.Update = &AgentUpdate{Version: version, State: "pending", JobID: job.ID, At: now}
	return r.persistLocked()
}

// finishAgentUpdateLocked records the agent's answer to an agent_update job. Success only means the binary was
// swapped; the update is done when the next heartbeat reports the new version.
func (r *Repository) finishAgentUpdateLocked(j *AgentJob, success bool, text I18nText) {
	a, ok := r.state.Agents[j.AgentID]
	if !ok || a.Update == nil || a.Update.JobID != j.ID || success {
		return
	}
	u := *a.Update // copies handed out share the pointer: replace, never change in place
	u.State, u.Text = "failed", &text
	a.Update = &u
}

// noteAgentVersionLocked ends a pending update once the agent reports the requested version.
func noteAgentVersionLocked(a *Agent) {
	if a.Update != nil && a.Update.State == "pending" && a.Version != "" && !updater.Newer(a.Update.Version, a.Version) {
		a.Update = nil
	}
}

// ExpireAgentUpdates marks pending updates as failed if the agent did not come back with the new version in time.
// It returns the agents concerned.
func (r *Repository) ExpireAgentUpdates(now time.Time) []*Agent {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*Agent
	for _, a := range r.state.Agents {
		if a.Update == nil || a.Update.State != "pending" || now.Sub(a.Update.At) < agentUpdateTimeout {
			continue
		}
		text := Text("msg.agentupdate.no_new_version", a.Update.Version)
		u := *a.Update
		u.State, u.Text = "failed", &text
		a.Update = &u
		cp := *a
		out = append(out, &cp)
	}
	if len(out) > 0 {
		_ = r.persistLocked()
	}
	return out
}
