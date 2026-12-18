package scheduler

import (
	"context"
	"log"
	"sort"
	"time"

	"github.com/mawi-ch/AutoCert/internal/agentrelease"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// agentUpdateTick is how often agent updates are checked; short, so a window works through its agents one by one.
const agentUpdateTick = time.Minute

// agentReleaseFetchRetry limits download attempts from GitHub while the release is missing.
const agentReleaseFetchRetry = time.Hour

// SetAgentReleases connects the store of signed agent binaries and enables automatic agent updates.
func (s *Service) SetAgentReleases(r *agentrelease.Store) { s.releases = r }

func (s *Service) startAgentUpdates(ctx context.Context) {
	if s.releases == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(agentUpdateTick)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.runAgentUpdates(ctx, time.Now())
			}
		}
	}()
}

// runAgentUpdates ends overdue updates and, for every tenant inside its maintenance window, starts the update of
// the next outdated agent – one agent per tenant at a time. An agent that failed in this window is skipped until
// the next one.
func (s *Service) runAgentUpdates(ctx context.Context, now time.Time) {
	super := store.AccessScope{IsSuperAdmin: true, Actor: "scheduler"}
	for _, a := range s.repo.ExpireAgentUpdates(now.UTC()) {
		s.record(a.TenantID, "agent.update_failed", a.ID, map[string]any{"version": a.Update.Version, "reason": "timeout"})
	}
	if s.releases == nil {
		return
	}
	version := s.releases.Version()
	agents := map[string][]*store.Agent{}
	for _, a := range s.repo.ListAgents(super) {
		agents[a.TenantID] = append(agents[a.TenantID], a)
	}
	for _, t := range s.repo.ListTenants(super) {
		windowStart, in := t.InUpdateWindow(now)
		if !in || !t.Active {
			continue
		}
		next := nextAgentToUpdate(agents[t.ID], version, windowStart)
		if next == nil || !s.ensureAgentRelease(ctx, now) {
			continue
		}
		if err := s.repo.EnqueueAgentUpdate(super, next.ID, version, s.releases.Payload); err != nil {
			log.Printf("[scheduler] agent update of %s not started: %v", next.ID, err)
			continue
		}
		s.record(t.ID, "agent.update_requested", next.ID, map[string]any{"version": version, "from": next.Version, "trigger": "window"})
	}
}

// nextAgentToUpdate picks the next agent of a tenant, or nil while another update is still running.
func nextAgentToUpdate(agents []*store.Agent, version string, windowStart time.Time) *store.Agent {
	sort.Slice(agents, func(i, j int) bool { return agents[i].Name < agents[j].Name })
	var next *store.Agent
	for _, a := range agents {
		if a.Update != nil && a.Update.State == "pending" {
			return nil
		}
		if next != nil || store.AgentUpdateBlocker(a, version) != "" {
			continue
		}
		if a.Update != nil && a.Update.State == "failed" && !a.Update.At.Before(windowStart) {
			continue // failed in this window: an admin looks at it first, or the next window tries again
		}
		next = a
	}
	return next
}

// ensureAgentRelease makes sure the signed release of the server version is stored, fetching it from GitHub at
// most once per agentReleaseFetchRetry.
func (s *Service) ensureAgentRelease(ctx context.Context, now time.Time) bool {
	if _, ok := s.releases.Release(); ok {
		return true
	}
	if !s.lastReleaseFetch.IsZero() && now.Sub(s.lastReleaseFetch) < agentReleaseFetchRetry {
		return false
	}
	s.lastReleaseFetch = now
	if _, err := s.releases.Fetch(ctx); err != nil {
		log.Printf("[scheduler] agent release %s could not be fetched: %v", s.releases.Version(), err)
		return false
	}
	s.record("", "agent_release.fetched", s.releases.Version(), map[string]any{"trigger": "window"})
	return true
}

func (s *Service) record(tenantID, action, id string, details map[string]any) {
	if s.audit == nil {
		return
	}
	resource := "agent"
	if action == "agent_release.fetched" {
		resource = "agent_release"
	}
	s.audit.Record(tenantID, "scheduler", "internal", action, resource, id, details)
	s.repo.SyncAudit()
}
