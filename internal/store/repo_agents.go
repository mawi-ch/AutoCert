package store

import (
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

func (r *Repository) SaveAgent(scope AccessScope, a *Agent) error {
	if err := AssertScope(scope, a.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if a.ID == "" {
		a.ID = NewUUID()
	}
	if prev, exists := r.state.Agents[a.ID]; exists {
		if err := AssertScope(scope, prev.TenantID); err != nil {
			return err
		}
		a.CreatedAt = prev.CreatedAt
		// Reported by the agent and owned by the update logic, not by callers holding an older copy.
		a.Container, a.Update = prev.Container, prev.Update
	} else {
		a.CreatedAt = time.Now().UTC() // new agent; callers may preset the ID (the agent handler does)
	}
	cp := *a
	r.state.Agents[a.ID] = &cp
	return r.persistLocked()
}

func (r *Repository) ListAgents(scope AccessScope) []*Agent {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Agent, 0)
	for _, a := range r.state.Agents {
		if matchesTenantFilter(scope, a.TenantID) {
			cp := *a
			out = append(out, &cp)
		}
	}
	return out
}

func (r *Repository) GetAgent(scope AccessScope, id string) (*Agent, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.state.Agents[id]
	if !ok {
		return nil, i18n.New("msg.store.agent_not_found")
	}
	if err := AssertScope(scope, a.TenantID); err != nil {
		return nil, err
	}
	cp := *a
	return &cp, nil
}

func (r *Repository) DeleteAgent(scope AccessScope, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.state.Agents[id]
	if !ok {
		return i18n.New("msg.store.agent_not_found")
	}
	if err := AssertScope(scope, a.TenantID); err != nil {
		return err
	}
	delete(r.state.Agents, id)
	for jid, j := range r.state.AgentJobs {
		if j.AgentID == id {
			scrubJobLocked(j)
			delete(r.state.AgentJobs, jid)
		}
	}
	return r.persistLocked()
}

// SetAgentNextThumbprint stores a pending mTLS certificate thumbprint for hitless agent rotation.
func (r *Repository) SetAgentNextThumbprint(agentID, nextThumb string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.state.Agents[agentID]
	if !ok {
		return i18n.New("msg.store.agent_not_found")
	}
	a.NextMTLSCertThumbprint = strings.ToUpper(strings.TrimSpace(nextThumb))
	return r.persistLocked()
}

// PromoteAgentNextThumbprint activates the pending mTLS thumbprint and returns the superseded thumbprint.
func (r *Repository) PromoteAgentNextThumbprint(agentID string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.state.Agents[agentID]
	if !ok {
		return "", i18n.New("msg.store.agent_not_found")
	}
	if a.NextMTLSCertThumbprint == "" {
		return "", nil
	}
	old := a.MTLSCertThumbprint
	a.MTLSCertThumbprint = a.NextMTLSCertThumbprint
	a.NextMTLSCertThumbprint = ""
	if err := r.persistLocked(); err != nil {
		return old, err
	}
	return old, nil
}

// LookupAgentIdentity returns (without a scope, only for the internal mTLS authentication) the agent,
// the certificates of the active tenant CAs and the revocation status of the client certificate with the given SHA-256 fingerprint.
func (r *Repository) LookupAgentIdentity(agentID, thumbprintSHA256 string) (agent *Agent, cas []*CertificateAuthority, certRevoked bool, err error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.state.Agents[agentID]
	if !ok {
		return nil, nil, false, errors.New("unknown agent")
	}
	cp := *a
	for _, ca := range r.state.CAs {
		if ca.TenantID == a.TenantID && ca.Status != "revoked" && ca.CertPEM != "" {
			c := *ca
			c.PrivateKeySealed = nil
			cas = append(cas, &c)
		}
	}
	for _, c := range r.state.Certificates {
		if c.TenantID == a.TenantID && strings.EqualFold(c.ThumbprintSHA256, thumbprintSHA256) {
			certRevoked = c.RevokedAt != nil || c.Status == "revoked"
			break
		}
	}
	return &cp, cas, certRevoked, nil
}

const (
	agentHeartbeatPersistInterval = 5 * time.Minute
	agentJobRetention             = 7 * 24 * time.Hour
	maxFinishedAgentJobs          = 200
)

// TouchAgentHeartbeat records a poll of the agent. It returns the version of an update that this poll completed.
func (r *Repository) TouchAgentHeartbeat(agentID, version, osArch string, container bool) (updated string) {
	if len(version) > 64 {
		version = version[:64]
	}
	if len(osArch) > 64 {
		osArch = osArch[:64]
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.state.Agents[agentID]
	if !ok {
		return
	}
	now := time.Now().UTC()
	changedMeta := a.Status != "online" ||
		(version != "" && a.Version != version) ||
		(osArch != "" && a.OSArch != osArch) || a.Container != container
	a.LastSeenAt = now
	a.Status = "online"
	if version != "" {
		a.Version = version
	}
	if osArch != "" {
		a.OSArch = osArch
	}
	a.Container = container
	if a.Update != nil {
		before := a.Update
		noteAgentVersionLocked(a)
		if a.Update == nil {
			updated, changedMeta = before.Version, true
		}
	}
	if r.lastHeartbeatPersist == nil {
		r.lastHeartbeatPersist = make(map[string]time.Time)
	}
	lastPersist := r.lastHeartbeatPersist[agentID]
	if !changedMeta && !lastPersist.IsZero() && now.Sub(lastPersist) < agentHeartbeatPersistInterval {
		return
	}
	r.lastHeartbeatPersist[agentID] = now
	if err := r.persistLocked(); err != nil {
		log.Printf("[store] heartbeat persist failed for agent %s: %v", agentID, err)
	}
	return updated
}

func (r *Repository) EnqueueAgentJob(scope AccessScope, job *AgentJob) error {
	if err := AssertScope(scope, job.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// An agent only receives jobs of its own tenant: leasing filters by agent ID alone.
	if a, ok := r.state.Agents[job.AgentID]; !ok || a.TenantID != job.TenantID {
		return i18n.New("msg.store.agent_not_found")
	}
	if job.ID == "" {
		job.ID = NewUUID()
	}
	if job.CreatedAt.IsZero() {
		job.CreatedAt = time.Now().UTC()
	}
	job.State = "queued"
	cp := *job
	// Never store the payload (contains private key & credentials) in plain text in the state.
	if r.vault != nil && len(cp.PayloadJSON) > 0 {
		t, ok := r.state.Tenants[cp.TenantID]
		if !ok {
			return i18n.New("msg.store.job_tenant_not_found")
		}
		sealed, err := r.vault.SealTenantSecret(cp.TenantID, t.WrappedDEK, "agent_job", cp.ID, cp.PayloadJSON)
		if err != nil {
			return fmt.Errorf("agent job payload could not be encrypted: %w", err)
		}
		cp.PayloadSealed = sealed
		cp.PayloadJSON = nil
	}
	r.state.AgentJobs[job.ID] = &cp
	return r.persistLocked()
}

const (
	agentJobLeaseTimeout = 10 * time.Minute // unacknowledged jobs are delivered again afterwards
	agentJobMaxAge       = 24 * time.Hour   // jobs never picked up expire (including deletion of the payload)
	maxJobsPerLease      = 5
	maxJobAttempts       = 5
)

// scrubJobLocked irrevocably removes the sensitive payload of a job.
func scrubJobLocked(j *AgentJob) {
	j.PayloadJSON = nil
	j.PayloadSealed = nil
}

// LeaseAgentJobs delivers due jobs of the agent. The payload is only decrypted here – and only for the
// response. Expired jobs are discarded, orphaned leases are delivered again (up to maxJobAttempts).
func (r *Repository) LeaseAgentJobs(agentID string) []*AgentJob {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	changed := false
	out := make([]*AgentJob, 0)
	for _, j := range r.state.AgentJobs {
		if (j.State == "queued" || j.State == "leased") && now.Sub(j.CreatedAt) > agentJobMaxAge {
			j.State = "expired"
			j.ResultMessage = "job not picked up in time"
			scrubJobLocked(j)
			r.finishTargetDeployLocked(j, false, Text("msg.deploy.job_expired"), now)
			changed = true
			continue
		}
		if j.AgentID != agentID {
			continue
		}
		orphaned := j.State == "leased" && j.LeasedAt != nil && now.Sub(*j.LeasedAt) > agentJobLeaseTimeout
		if orphaned && j.Attempts >= maxJobAttempts {
			j.State = "failed"
			j.ResultMessage = "exceeded maximum delivery attempts"
			scrubJobLocked(j)
			r.finishTargetDeployLocked(j, false, Text("msg.deploy.job_attempts_exceeded"), now)
			changed = true
			continue
		}
		if j.State != "queued" && !orphaned {
			continue
		}
		if len(out) >= maxJobsPerLease {
			break
		}
		cp := *j
		if j.PayloadSealed != nil && r.vault != nil {
			t, ok := r.state.Tenants[j.TenantID]
			if !ok {
				continue
			}
			plain, err := r.vault.OpenTenantSecret(j.TenantID, t.WrappedDEK, "agent_job", j.ID, j.PayloadSealed)
			if err != nil {
				j.State = "failed"
				j.ResultMessage = "payload cannot be decrypted"
				scrubJobLocked(j)
				r.finishTargetDeployLocked(j, false, Text("msg.deploy.job_payload_unreadable"), now)
				changed = true
				continue
			}
			cp.PayloadJSON = plain
			cp.PayloadSealed = nil
		}
		j.State = "leased"
		j.Attempts++
		j.LeasedAt = &now
		changed = true
		out = append(out, &cp)
	}
	if r.pruneAgentJobsLocked(now) {
		changed = true
	}
	if changed {
		if err := r.persistLocked(); err != nil {
			log.Printf("[store] lease persist failed for agent %s: %v", agentID, err)
		}
	}
	return out
}

// finishTargetDeployLocked records the outcome of a deploy job on the target waiting for it with
// "queued_for_agent:<job>" – also for jobs that expire or fail undelivered, so the target does not wait forever.
func (r *Repository) finishTargetDeployLocked(j *AgentJob, success bool, text I18nText, now time.Time) {
	for _, tg := range r.state.Targets {
		if tg.TenantID != j.TenantID || tg.LastDeployStatus != "queued_for_agent:"+j.ID {
			continue
		}
		tg.LastDeployedAt = &now
		if !success {
			tg.LastDeployStatus, tg.LastDeployText = "error", &text
			tg.DeployFailCount++
			if j.CertID != "" {
				r.recordCertEventLocked(tg.TenantID, j.CertID, "deploy_failed", map[string]string{"target": tg.Name, "error": text.String(i18n.Default)})
			}
			continue
		}
		tg.LastDeployStatus, tg.LastDeployText = "ok", &text
		tg.DeployedCertID, tg.DeployFailCount = j.CertID, 0
		if c, ok := r.state.Certificates[j.CertID]; ok {
			tg.DeployedThumbprint = c.ThumbprintSHA1
		}
		if j.CertID != "" {
			r.recordCertEventLocked(tg.TenantID, j.CertID, "deployed", map[string]string{"target": tg.Name})
		}
	}
}

// text is what the agent reports as the outcome (message key); without it the raw message is shown as it is.
func (r *Repository) CompleteAgentJob(agentID, jobID string, success bool, message string, text *I18nText) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, ok := r.state.AgentJobs[jobID]
	if !ok || j.AgentID != agentID {
		return i18n.New("msg.store.job_not_found")
	}
	if j.State != "leased" {
		return i18n.New("msg.store.job_not_leased")
	}
	now := time.Now().UTC()
	scrubJobLocked(j) // Delete private key & credentials immediately after completion
	j.CompletedAt = &now
	limit := 2000
	if j.JobType == "iis_sites" { // the answer is the site list itself
		limit = 32 * 1024
	}
	if len(message) > limit {
		message = message[:limit]
	}
	j.ResultMessage = message
	if success {
		j.State = "completed"
	} else {
		j.State = "failed"
	}
	if text == nil {
		raw := Text("msg.deploy.raw", message)
		text = &raw
	}
	r.finishTargetDeployLocked(j, success, *text, now)
	if j.JobType == "agent_update" {
		r.finishAgentUpdateLocked(j, success, *text)
	}
	for _, pub := range r.state.Publishers {
		if pub.TenantID != j.TenantID || (pub.LastStatus != "queued_for_agent:"+jobID && (j.TargetID == "" || pub.ID != j.TargetID)) {
			continue
		}
		if j.JobType == "publish_crl" {
			pub.LastPublishedAt = &now
			if success {
				pub.LastStatus, pub.LastText = "ok", nil
			} else {
				pub.LastStatus, pub.LastText = "error", text
			}
		}
	}
	r.pruneAgentJobsLocked(now)
	return r.persistLocked()
}

func (r *Repository) pruneAgentJobsLocked(now time.Time) bool {
	pruned := false
	var finished []*AgentJob
	for id, j := range r.state.AgentJobs {
		if j.State != "completed" && j.State != "failed" && j.State != "expired" {
			continue
		}
		ref := j.CreatedAt
		if j.CompletedAt != nil {
			ref = *j.CompletedAt
		}
		if now.Sub(ref) > agentJobRetention {
			delete(r.state.AgentJobs, id)
			pruned = true
			continue
		}
		finished = append(finished, j)
	}
	if len(finished) > maxFinishedAgentJobs {
		sort.Slice(finished, func(a, b int) bool {
			ta, tb := finished[a].CreatedAt, finished[b].CreatedAt
			if finished[a].CompletedAt != nil {
				ta = *finished[a].CompletedAt
			}
			if finished[b].CompletedAt != nil {
				tb = *finished[b].CompletedAt
			}
			return ta.After(tb)
		})
		for _, j := range finished[maxFinishedAgentJobs:] {
			delete(r.state.AgentJobs, j.ID)
			pruned = true
		}
	}
	return pruned
}

// GetAgentJob returns state and result of a job (without payload).
func (r *Repository) GetAgentJob(scope AccessScope, id string) (*AgentJob, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	j, ok := r.state.AgentJobs[id]
	if !ok {
		return nil, i18n.New("msg.store.job_not_found")
	}
	if err := AssertScope(scope, j.TenantID); err != nil {
		return nil, err
	}
	cp := *j
	cp.PayloadJSON, cp.PayloadSealed = nil, nil
	return &cp, nil
}

// AgentJobCount is the number of open (queued, leased) and failed (failed, expired) jobs of an agent; finished
// jobs only count while they are kept (agentJobRetention).
type AgentJobCount struct {
	Open   int `json:"open"`
	Failed int `json:"failed"`
}

// AgentJobCounts returns the job counts per agent ID within the scope.
func (r *Repository) AgentJobCounts(scope AccessScope) map[string]AgentJobCount {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := map[string]AgentJobCount{}
	for _, j := range r.state.AgentJobs {
		if !matchesTenantFilter(scope, j.TenantID) {
			continue
		}
		c := out[j.AgentID]
		switch j.State {
		case "queued", "leased":
			c.Open++
		case "failed", "expired":
			c.Failed++
		}
		out[j.AgentID] = c
	}
	return out
}
