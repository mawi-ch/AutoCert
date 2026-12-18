package store

import (
	"testing"
	"time"
)

func TestInUpdateWindow(t *testing.T) {
	loc := time.FixedZone("test", 3600)
	at := func(h, m int) time.Time { return time.Date(2026, 12, 18, h, m, 0, 0, loc) }
	night := &Tenant{AgentUpdatePolicy: AgentUpdateWindow, AgentUpdateWindowStart: "23:00", AgentUpdateWindowHours: 3}
	for _, c := range []struct {
		t    *Tenant
		now  time.Time
		in   bool
		from time.Time
	}{
		{night, at(22, 59), false, time.Time{}},
		{night, at(23, 0), true, at(23, 0)},
		{night, at(1, 30), true, at(23, 0).AddDate(0, 0, -1)}, // window of the previous evening
		{night, at(2, 0), false, time.Time{}},
		{&Tenant{AgentUpdatePolicy: AgentUpdateWindow, AgentUpdateWindowStart: "02:00", AgentUpdateWindowHours: 2}, at(3, 59), true, at(2, 0)},
		{&Tenant{AgentUpdatePolicy: AgentUpdateManual, AgentUpdateWindowStart: "02:00", AgentUpdateWindowHours: 2}, at(3, 0), false, time.Time{}},
		{&Tenant{AgentUpdatePolicy: "maintenance_window"}, at(3, 0), false, time.Time{}}, // old default: manual
	} {
		from, in := c.t.InUpdateWindow(c.now)
		if in != c.in || !from.Equal(c.from) {
			t.Errorf("%+v at %s: got %v %s, want %v %s", c.t, c.now.Format("15:04"), in, from, c.in, c.from)
		}
	}
}

func TestEnqueueAgentUpdate(t *testing.T) {
	repo, tn, scope := newJobTestRepo(t)
	super := AccessScope{IsSuperAdmin: true, Actor: "test"}
	if tn.AgentUpdatePolicy != AgentUpdateManual {
		t.Errorf("new tenants update manually, got %q", tn.AgentUpdatePolicy)
	}
	other, err := repo.CreateTenant(super, "tb", "B", "b@example.ch")
	if err != nil {
		t.Fatal(err)
	}
	ag := &Agent{ID: "ag-1", TenantID: tn.ID, Name: "dc01"}
	if err := repo.SaveAgent(scope, ag); err != nil {
		t.Fatal(err)
	}
	payload := func(osArch, id string) ([]byte, bool) {
		return []byte(`{"os_arch":"` + osArch + `","download_url":"/agent/v1/` + id + `/release/x"}`), osArch != "linux/riscv64"
	}
	try := func(sc AccessScope) error { return repo.EnqueueAgentUpdate(sc, "ag-1", "1.1.0", payload) }

	if err := try(scope); err == nil {
		t.Fatal("agent without heartbeat must not be updated")
	}
	repo.TouchAgentHeartbeat("ag-1", "1.1.0", "linux/amd64", false)
	if err := try(scope); err == nil {
		t.Fatal("agent on the target version must not be updated")
	}
	repo.TouchAgentHeartbeat("ag-1", "1.0.0", "linux/amd64", true)
	if err := try(scope); err == nil {
		t.Fatal("container agents are updated with a new image, never by AutoCert")
	}
	repo.TouchAgentHeartbeat("ag-1", "1.0.0", "linux/riscv64", false)
	if err := try(scope); err == nil {
		t.Fatal("platform without binary must fail")
	}
	repo.TouchAgentHeartbeat("ag-1", "1.0.0", "linux/amd64", false)
	if err := try(AccessScope{TenantID: other.ID, Actor: "test"}); err == nil {
		t.Fatal("another tenant must not update the agent")
	}
	if err := try(scope); err != nil {
		t.Fatalf("update: %v", err)
	}
	if err := try(scope); err == nil {
		t.Fatal("second request while the first runs must fail")
	}
	jobs := repo.LeaseAgentJobs("ag-1")
	if len(jobs) != 1 || jobs[0].JobType != "agent_update" || string(jobs[0].PayloadJSON) == "" {
		t.Fatalf("leased jobs: %+v", jobs)
	}

	// A health check that saves an older copy of the agent keeps the update state.
	stale, _ := repo.GetAgent(scope, "ag-1")
	stale.Update = nil
	_ = repo.SaveAgent(scope, stale)

	// The agent swaps its binary (ack), the update ends with the next heartbeat on the new version.
	if err := repo.CompleteAgentJob("ag-1", jobs[0].ID, true, "ok", nil); err != nil {
		t.Fatal(err)
	}
	if a, _ := repo.GetAgent(scope, "ag-1"); a.Update == nil || a.Update.State != "pending" {
		t.Fatalf("update must stay pending until the new version reports: %+v", a.Update)
	}
	if v := repo.TouchAgentHeartbeat("ag-1", "1.0.0", "linux/amd64", false); v != "" {
		t.Fatal("old version reported: not done yet")
	}
	if v := repo.TouchAgentHeartbeat("ag-1", "1.1.0", "linux/amd64", false); v != "1.1.0" {
		t.Fatalf("new version reported: expected completion, got %q", v)
	}
	if a, _ := repo.GetAgent(scope, "ag-1"); a.Update != nil {
		t.Fatalf("update record must be gone: %+v", a.Update)
	}
}

func TestAgentUpdateFailures(t *testing.T) {
	repo, tn, scope := newJobTestRepo(t)
	for _, id := range []string{"ag-1", "ag-2"} {
		_ = repo.SaveAgent(scope, &Agent{ID: id, TenantID: tn.ID, Name: id})
		repo.TouchAgentHeartbeat(id, "1.0.0", "windows/amd64", false)
	}
	payload := func(string, string) ([]byte, bool) { return []byte(`{}`), true }
	_ = repo.EnqueueAgentUpdate(scope, "ag-1", "1.1.0", payload)
	_ = repo.EnqueueAgentUpdate(scope, "ag-2", "1.1.0", payload)

	job := repo.LeaseAgentJobs("ag-1")[0]
	_ = repo.CompleteAgentJob("ag-1", job.ID, false, "self-test failed", nil)
	if a, _ := repo.GetAgent(scope, "ag-1"); a.Update == nil || a.Update.State != "failed" || a.Update.Text == nil {
		t.Fatalf("failed ack must be recorded: %+v", a.Update)
	}

	if got := repo.ExpireAgentUpdates(time.Now().Add(time.Minute)); len(got) != 0 {
		t.Fatal("not overdue yet")
	}
	got := repo.ExpireAgentUpdates(time.Now().Add(agentUpdateTimeout + time.Minute))
	if len(got) != 1 || got[0].ID != "ag-2" || got[0].Update.State != "failed" {
		t.Fatalf("overdue update: %+v", got)
	}
	if err := repo.SetTenantAgentUpdates(scope, tn.ID, AgentUpdateWindow, "2:00", 2); err == nil {
		t.Error("start time must be HH:MM")
	}
	if err := repo.SetTenantAgentUpdates(scope, tn.ID, AgentUpdateWindow, "02:00", 13); err == nil {
		t.Error("window longer than 12 hours must be rejected")
	}
	if err := repo.SetTenantAgentUpdates(scope, tn.ID, AgentUpdateManual, "02:00", 2); err != nil {
		t.Fatal(err)
	}
	if tt, _ := repo.GetTenant(scope, tn.ID); tt.AgentUpdateWindowStart != "" || tt.AgentUpdateWindowHours != 0 {
		t.Errorf("manual policy clears the window: %+v", tt)
	}
}
