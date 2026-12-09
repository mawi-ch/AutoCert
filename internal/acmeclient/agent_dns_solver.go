package acmeclient

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/agent"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// agentDNSSolver sets the TXT record on a Windows DNS server through an agent of the tenant (provider code
// agent_windows_dns): it queues a dns_txt job and waits for the agent's acknowledgement.
type agentDNSSolver struct {
	AgentID string `json:"agent_id"`
	Zone    string `json:"zone"`
	Server  string `json:"dns_server"`

	repo     *store.Repository
	tenantID string
}

// agentDNSTimeout bounds the wait for the agent (it polls every few seconds).
var agentDNSTimeout = 2 * time.Minute

var agentDNSPoll = 2 * time.Second

func (a *agentDNSSolver) PresentTXT(ctx context.Context, fqdn, txtValue string) error {
	return a.run(ctx, "present", fqdn, txtValue)
}

func (a *agentDNSSolver) CleanUpTXT(ctx context.Context, fqdn, txtValue string) error {
	return a.run(ctx, "cleanup", fqdn, txtValue)
}

// recordName returns the name relative to the zone ("@" for the apex).
func (a *agentDNSSolver) recordName(fqdn string) (string, error) {
	name := strings.ToLower(strings.TrimSuffix(fqdn, "."))
	zone := strings.ToLower(strings.TrimSuffix(a.Zone, "."))
	if name == zone {
		return "@", nil
	}
	rel, ok := strings.CutSuffix(name, "."+zone)
	if !ok {
		return "", i18n.New("msg.dns.agent_zone_mismatch", fqdn, a.Zone)
	}
	return rel, nil
}

func (a *agentDNSSolver) run(ctx context.Context, action, fqdn, value string) error {
	if a.repo == nil {
		return i18n.New("msg.dns.agent_unavailable")
	}
	name, err := a.recordName(fqdn)
	if err != nil {
		return err
	}
	req := agent.DNSTXTRequest{Action: action, Zone: a.Zone, Name: name, Value: value, Server: a.Server}
	if _, err := req.Script(); err != nil { // reject invalid input before it reaches the agent
		return err
	}
	payload, _ := json.Marshal(req)
	scope := store.AccessScope{TenantID: a.tenantID, Actor: "acme-dns01"}
	job := &store.AgentJob{TenantID: a.tenantID, AgentID: a.AgentID, JobType: "dns_txt", PayloadJSON: payload}
	if err := a.repo.EnqueueAgentJob(scope, job); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, agentDNSTimeout)
	defer cancel()
	t := time.NewTicker(agentDNSPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return i18n.New("msg.dns.agent_timeout", a.AgentID)
		case <-t.C:
		}
		j, err := a.repo.GetAgentJob(scope, job.ID)
		if err != nil {
			return err
		}
		switch j.State {
		case "completed":
			return nil
		case "failed", "expired":
			return i18n.New("msg.dns.agent_failed", j.ResultMessage)
		}
	}
}
