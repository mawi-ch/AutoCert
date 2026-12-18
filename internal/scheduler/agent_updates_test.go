package scheduler

import (
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestNextAgentToUpdate(t *testing.T) {
	windowStart := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	online := func(name, version string) *store.Agent {
		return &store.Agent{ID: name, Name: name, Status: "online", Version: version, OSArch: "linux/amd64"}
	}

	if a := nextAgentToUpdate([]*store.Agent{online("b", "1.0.0"), online("a", "1.0.0")}, "1.1.0", windowStart); a == nil || a.Name != "a" {
		t.Fatalf("expected agent a first, got %+v", a)
	}

	running := online("a", "1.0.0")
	running.Update = &store.AgentUpdate{Version: "1.1.0", State: "pending", At: windowStart}
	if a := nextAgentToUpdate([]*store.Agent{running, online("b", "1.0.0")}, "1.1.0", windowStart); a != nil {
		t.Fatalf("one agent per tenant at a time, got %+v", a)
	}

	failedNow := online("a", "1.0.0")
	failedNow.Update = &store.AgentUpdate{Version: "1.1.0", State: "failed", At: windowStart.Add(10 * time.Minute)}
	if a := nextAgentToUpdate([]*store.Agent{failedNow, online("b", "1.0.0")}, "1.1.0", windowStart); a == nil || a.Name != "b" {
		t.Fatalf("an agent that failed in this window is skipped, got %+v", a)
	}
	failedBefore := online("a", "1.0.0")
	failedBefore.Update = &store.AgentUpdate{Version: "1.1.0", State: "failed", At: windowStart.Add(-24 * time.Hour)}
	if a := nextAgentToUpdate([]*store.Agent{failedBefore}, "1.1.0", windowStart); a == nil {
		t.Fatal("the next window tries again")
	}

	container := online("c", "1.0.0")
	container.Container = true
	offline := online("d", "1.0.0")
	offline.Status = "offline"
	if a := nextAgentToUpdate([]*store.Agent{container, offline, online("e", "1.1.0")}, "1.1.0", windowStart); a != nil {
		t.Fatalf("containers, offline and current agents are never picked, got %+v", a)
	}
}
