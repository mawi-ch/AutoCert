package store

import (
	"sort"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

const (
	resolvedIncidentRetention = 30 * 24 * time.Hour
	maxResolvedIncidents      = 500
)

func (r *Repository) SaveEndpoint(scope AccessScope, ep *MonitoredEndpoint) error {
	if err := AssertScope(scope, ep.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if ep.ID == "" {
		ep.ID = NewUUID()
		ep.CreatedAt = time.Now().UTC()
	} else if prev, exists := r.state.Endpoints[ep.ID]; exists {
		if err := AssertScope(scope, prev.TenantID); err != nil {
			return err
		}
	}
	cp := *ep
	r.state.Endpoints[ep.ID] = &cp
	return r.persistLocked()
}

func (r *Repository) ListEndpoints(scope AccessScope) []*MonitoredEndpoint {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*MonitoredEndpoint, 0)
	for _, ep := range r.state.Endpoints {
		if matchesTenantFilter(scope, ep.TenantID) {
			cp := *ep
			out = append(out, &cp)
		}
	}
	return out
}

func (r *Repository) GetEndpoint(scope AccessScope, id string) (*MonitoredEndpoint, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ep, ok := r.state.Endpoints[id]
	if !ok {
		return nil, i18n.New("msg.store.endpoint_not_found")
	}
	if err := AssertScope(scope, ep.TenantID); err != nil {
		return nil, err
	}
	cp := *ep
	return &cp, nil
}

func (r *Repository) DeleteEndpoint(scope AccessScope, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	ep, ok := r.state.Endpoints[id]
	if !ok {
		return i18n.New("msg.store.endpoint_not_found")
	}
	if err := AssertScope(scope, ep.TenantID); err != nil {
		return err
	}
	delete(r.state.Endpoints, id)
	return r.persistLocked()
}

func (r *Repository) ResolveIncidentByID(scope AccessScope, id string) (*Incident, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	inc, ok := r.state.Incidents[id]
	if !ok {
		return nil, i18n.New("msg.store.incident_not_found")
	}
	if err := AssertScope(scope, inc.TenantID); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	inc.State = "resolved"
	inc.ResolvedAt = &now
	cp := *inc
	r.pruneResolvedIncidentsLocked(now)
	return &cp, r.persistLocked()
}

func (r *Repository) UpsertIncident(scope AccessScope, inc *Incident) (*Incident, bool, error) {
	if err := AssertScope(scope, inc.TenantID); err != nil {
		return nil, false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, existing := range r.state.Incidents {
		if existing.TenantID == inc.TenantID && existing.DedupKey == inc.DedupKey && existing.State != "resolved" {
			existing.Details = inc.Details
			existing.DetailsText = inc.DetailsText
			existing.Severity = inc.Severity
			cp := *existing
			return &cp, false, r.persistLocked()
		}
	}

	now := time.Now().UTC()
	inc.ID = NewUUID()
	inc.State = "open"
	inc.OpenedAt = now
	cp := *inc
	r.state.Incidents[inc.ID] = &cp
	r.pruneResolvedIncidentsLocked(now)
	ret := cp
	return &ret, true, r.persistLocked()
}

func (r *Repository) ResolveIncidentByDedupKey(scope AccessScope, tenantID, dedupKey string) (*Incident, bool, error) {
	if err := AssertScope(scope, tenantID); err != nil {
		return nil, false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, existing := range r.state.Incidents {
		if existing.TenantID == tenantID && existing.DedupKey == dedupKey && existing.State != "resolved" {
			now := time.Now().UTC()
			existing.State = "resolved"
			existing.ResolvedAt = &now
			cp := *existing
			r.pruneResolvedIncidentsLocked(now)
			return &cp, true, r.persistLocked()
		}
	}
	return nil, false, nil
}

func (r *Repository) pruneResolvedIncidentsLocked(now time.Time) {
	var resolved []*Incident
	for id, inc := range r.state.Incidents {
		if inc.State != "resolved" {
			continue
		}
		ref := inc.OpenedAt
		if inc.ResolvedAt != nil {
			ref = *inc.ResolvedAt
		}
		if now.Sub(ref) > resolvedIncidentRetention {
			delete(r.state.Incidents, id)
			continue
		}
		resolved = append(resolved, inc)
	}
	if len(resolved) > maxResolvedIncidents {
		sort.Slice(resolved, func(a, b int) bool {
			ta, tb := resolved[a].OpenedAt, resolved[b].OpenedAt
			if resolved[a].ResolvedAt != nil {
				ta = *resolved[a].ResolvedAt
			}
			if resolved[b].ResolvedAt != nil {
				tb = *resolved[b].ResolvedAt
			}
			return ta.After(tb)
		})
		for _, inc := range resolved[maxResolvedIncidents:] {
			delete(r.state.Incidents, inc.ID)
		}
	}
}

func (r *Repository) ListIncidents(scope AccessScope) []*Incident {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Incident, 0)
	for _, inc := range r.state.Incidents {
		if matchesTenantFilter(scope, inc.TenantID) {
			cp := *inc
			out = append(out, &cp)
		}
	}
	return out
}

func (r *Repository) GetAlertConfig(scope AccessScope, tenantID string) *AlertChannelConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if err := AssertScope(scope, tenantID); err != nil {
		return nil
	}
	cfg, ok := r.state.AlertConfigs[tenantID]
	if !ok {
		return &AlertChannelConfig{TenantID: tenantID, SMTPTo: []string{}}
	}
	cp := *cfg
	if cp.SMTPTo == nil {
		cp.SMTPTo = []string{}
	}
	if r.vault != nil {
		if t, ok := r.state.Tenants[tenantID]; ok {
			if cp.TeamsWebhookSealed != nil {
				if plain, err := r.vault.OpenTenantSecret(tenantID, t.WrappedDEK, "alert_teams_url", tenantID, cp.TeamsWebhookSealed); err == nil {
					cp.TeamsWebhookURL = string(plain)
				}
			}
			if cp.TicketHookSealed != nil {
				if plain, err := r.vault.OpenTenantSecret(tenantID, t.WrappedDEK, "alert_ticket_url", tenantID, cp.TicketHookSealed); err == nil {
					cp.TicketHookURL = string(plain)
				}
			}
			if cp.TicketHMACKeySealed != nil {
				if plain, err := r.vault.OpenTenantSecret(tenantID, t.WrappedDEK, "alert_hmac", tenantID, cp.TicketHMACKeySealed); err == nil {
					cp.TicketHMACKey = string(plain)
				}
			}
			if cp.M365ClientSecretSealed != nil {
				if plain, err := r.vault.OpenTenantSecret(tenantID, t.WrappedDEK, "alert_m365", tenantID, cp.M365ClientSecretSealed); err == nil {
					cp.M365ClientSecret = string(plain)
				}
			}
		}
	}
	cp.TeamsWebhookSealed = nil
	cp.TicketHookSealed = nil
	cp.TicketHMACKeySealed = nil
	cp.M365ClientSecretSealed = nil
	return &cp
}

func (r *Repository) SaveAlertConfig(scope AccessScope, cfg *AlertChannelConfig) error {
	if err := AssertScope(scope, cfg.TenantID); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cfg.UpdatedAt = time.Now().UTC()
	cp := *cfg
	if cp.SMTPTo == nil {
		cp.SMTPTo = []string{}
	}
	if r.vault != nil {
		if t, ok := r.state.Tenants[cfg.TenantID]; ok {
			if cp.TeamsWebhookURL != "" {
				blob, err := r.vault.SealTenantSecret(cfg.TenantID, t.WrappedDEK, "alert_teams_url", cfg.TenantID, []byte(cp.TeamsWebhookURL))
				if err != nil {
					return err
				}
				cp.TeamsWebhookSealed = blob
				cp.TeamsWebhookURL = ""
			} else {
				cp.TeamsWebhookSealed = nil
			}
			if cp.TicketHookURL != "" {
				blob, err := r.vault.SealTenantSecret(cfg.TenantID, t.WrappedDEK, "alert_ticket_url", cfg.TenantID, []byte(cp.TicketHookURL))
				if err != nil {
					return err
				}
				cp.TicketHookSealed = blob
				cp.TicketHookURL = ""
			} else {
				cp.TicketHookSealed = nil
			}
			if cp.TicketHMACKey != "" {
				blob, err := r.vault.SealTenantSecret(cfg.TenantID, t.WrappedDEK, "alert_hmac", cfg.TenantID, []byte(cp.TicketHMACKey))
				if err != nil {
					return err
				}
				cp.TicketHMACKeySealed = blob
				cp.TicketHMACKey = ""
			} else {
				cp.TicketHMACKeySealed = nil
			}
			if cp.M365ClientSecret != "" {
				blob, err := r.vault.SealTenantSecret(cfg.TenantID, t.WrappedDEK, "alert_m365", cfg.TenantID, []byte(cp.M365ClientSecret))
				if err != nil {
					return err
				}
				cp.M365ClientSecretSealed = blob
				cp.M365ClientSecret = ""
			} else {
				cp.M365ClientSecretSealed = nil
			}
		}
	}
	r.state.AlertConfigs[cfg.TenantID] = &cp
	return r.persistLocked()
}
