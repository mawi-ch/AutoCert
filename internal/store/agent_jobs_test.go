package store

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/crypto"
)

func newJobTestRepo(t *testing.T) (*Repository, *Tenant, AccessScope) {
	t.Helper()
	kek := make([]byte, crypto.KeySize)
	_, _ = rand.Read(kek)
	vault, err := crypto.NewConfigurableEnvelopeVault(kek, true)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := NewRepository(vault, "")
	if err != nil {
		t.Fatal(err)
	}
	super := AccessScope{IsSuperAdmin: true, Actor: "test"}
	tn, err := repo.CreateTenant(super, "kunde-a", "Kunde A", "a@example.ch")
	if err != nil {
		t.Fatal(err)
	}
	repo.state.Agents["agent-1"] = &Agent{ID: "agent-1", TenantID: tn.ID, Name: "a1"}
	return repo, tn, AccessScope{TenantID: tn.ID, IsSuperAdmin: true, Actor: "test"}
}

func TestAgentJobPayloadSealedAtRestAndScrubbedAfterAck(t *testing.T) {
	repo, tn, scope := newJobTestRepo(t)
	secret := []byte(`{"bundle":{"private_key_pem":"-----BEGIN PRIVATE KEY-----TOPSECRET"}}`)
	repo.state.Certificates["cert-1"] = &Certificate{ID: "cert-1", TenantID: tn.ID, ThumbprintSHA1: "ABC123"}
	job := &AgentJob{TenantID: tn.ID, AgentID: "agent-1", JobType: "deploy_cert", CertID: "cert-1", PayloadJSON: secret}
	if err := repo.EnqueueAgentJob(scope, job); err != nil {
		t.Fatal(err)
	}

	raw, _ := json.Marshal(repo.state)
	if bytes.Contains(raw, []byte("TOPSECRET")) {
		t.Fatal("stored private key must not be plaintext")
	}

	if got := repo.LeaseAgentJobs("agent-other"); len(got) != 0 {
		t.Fatal("another agent must not receive jobs")
	}
	leased := repo.LeaseAgentJobs("agent-1")
	if len(leased) != 1 || !bytes.Equal(leased[0].PayloadJSON, secret) {
		t.Fatalf("agent must receive the decrypted payload, got %d jobs", len(leased))
	}
	if again := repo.LeaseAgentJobs("agent-1"); len(again) != 0 {
		t.Fatal("an already leased job must not be delivered again")
	}

	if err := repo.CompleteAgentJob("agent-other", job.ID, true, "ok", nil); err == nil {
		t.Fatal("another agent must not acknowledge the job")
	}
	tg := &Target{ID: "tg-1", TenantID: tn.ID, LastDeployStatus: "queued_for_agent:" + job.ID}
	repo.state.Targets[tg.ID] = tg
	done := Text("msg.deploy.ok_agent_linux")
	if err := repo.CompleteAgentJob("agent-1", job.ID, true, "ok", &done); err != nil {
		t.Fatal(err)
	}
	if tg.LastDeployStatus != "ok" || tg.LastDeployText == nil || tg.LastDeployText.Key != "msg.deploy.ok_agent_linux" || tg.LastDeployedAt == nil || tg.DeployedCertID != "cert-1" || tg.DeployedThumbprint != "ABC123" {
		t.Fatalf("target system not updated from the acknowledgement: %q", tg.LastDeployStatus)
	}
	if err := repo.CompleteAgentJob("agent-1", job.ID, true, "ok", nil); err == nil {
		t.Fatal("a duplicate acknowledgement must be rejected")
	}
	stored := repo.state.AgentJobs[job.ID]
	if len(stored.PayloadJSON) != 0 || stored.PayloadSealed != nil {
		t.Fatal("payload must be deleted after completion")
	}
}

func TestAgentJobOrphanedLeaseIsRedeliveredAndStaleJobsExpire(t *testing.T) {
	repo, tn, scope := newJobTestRepo(t)
	job := &AgentJob{TenantID: tn.ID, AgentID: "agent-1", JobType: "deploy_cert", PayloadJSON: []byte(`{"k":"v"}`)}
	if err := repo.EnqueueAgentJob(scope, job); err != nil {
		t.Fatal(err)
	}
	if len(repo.LeaseAgentJobs("agent-1")) != 1 {
		t.Fatal("job must be leased")
	}
	old := time.Now().UTC().Add(-agentJobLeaseTimeout - time.Minute)
	repo.state.AgentJobs[job.ID].LeasedAt = &old
	if len(repo.LeaseAgentJobs("agent-1")) != 1 {
		t.Fatal("an orphaned lease must be delivered again")
	}

	tg := &Target{ID: "tg-1", TenantID: tn.ID, LastDeployStatus: "queued_for_agent:" + job.ID}
	repo.state.Targets[tg.ID] = tg
	repo.state.AgentJobs[job.ID].CreatedAt = time.Now().UTC().Add(-agentJobMaxAge - time.Hour)
	repo.state.AgentJobs[job.ID].LeasedAt = &old
	if len(repo.LeaseAgentJobs("agent-1")) != 0 {
		t.Fatal("an expired job must no longer be delivered")
	}
	if j := repo.state.AgentJobs[job.ID]; j.State != "expired" || j.PayloadSealed != nil {
		t.Fatalf("an expired job must be 'expired' and scrubbed, state=%s", j.State)
	}
	if tg.LastDeployStatus != "error" || tg.LastDeployText == nil || tg.LastDeployText.Key != "msg.deploy.job_expired" || tg.DeployFailCount != 1 || tg.LastDeployedAt == nil {
		t.Fatalf("an expired job must mark its target as failed, got %q", tg.LastDeployStatus)
	}
}

func TestTokenVersionBumpsOnSecurityRelevantChanges(t *testing.T) {
	repo, err := NewRepository(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	super := AccessScope{IsSuperAdmin: true, Actor: "test"}
	a1 := &User{Username: "a1", PasswordHash: "h", GlobalRole: "GlobalSuperAdmin"}
	a2 := &User{Username: "a2", PasswordHash: "h", GlobalRole: "GlobalSuperAdmin"}
	_ = repo.SaveUser(super, a1)
	_ = repo.SaveUser(super, a2)

	u, _ := repo.GetUserByID(a1.ID)
	u.Email = "neu@example.ch"
	_ = repo.SaveUser(super, u)
	if got, _ := repo.GetUserByID(a1.ID); got.TokenVersion != 0 {
		t.Fatalf("email change must not invalidate sessions (version %d)", got.TokenVersion)
	}

	u, _ = repo.GetUserByID(a1.ID)
	u.PasswordHash = "neu"
	u.TokenVersion = 99 // Client-side manipulation must be ignored
	_ = repo.SaveUser(super, u)
	if got, _ := repo.GetUserByID(a1.ID); got.TokenVersion != 1 {
		t.Fatalf("password change must set the version to 1, is %d", got.TokenVersion)
	}

	u, _ = repo.GetUserByID(a1.ID)
	u.Disabled = true
	_ = repo.SaveUser(super, u)
	if got, _ := repo.GetUserByID(a1.ID); got.TokenVersion != 2 {
		t.Fatalf("locking must bump the version, is %d", got.TokenVersion)
	}
}

func TestSaveAgentSetsCreatedAtOnce(t *testing.T) {
	repo, _ := NewRepository(nil, "")
	super := AccessScope{IsSuperAdmin: true}
	r := &Agent{ID: "preset-id", TenantID: "t1", Name: "a"}
	if err := repo.SaveAgent(super, r); err != nil {
		t.Fatal(err)
	}
	first, _ := repo.GetAgent(super, "preset-id")
	if first.CreatedAt.IsZero() {
		t.Fatal("created_at not set for an agent with a preset ID")
	}
	update := *first
	update.CreatedAt = time.Time{}
	update.Name = "b"
	_ = repo.SaveAgent(super, &update)
	if got, _ := repo.GetAgent(super, "preset-id"); !got.CreatedAt.Equal(first.CreatedAt) {
		t.Fatalf("update changed created_at: %v -> %v", first.CreatedAt, got.CreatedAt)
	}
}
