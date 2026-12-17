package store

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"strings"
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
		t.Fatal("Private Key darf im gespeicherten Zustand nicht im Klartext stehen")
	}

	if got := repo.LeaseAgentJobs("agent-other"); len(got) != 0 {
		t.Fatal("fremder Agent darf keine Jobs erhalten")
	}
	leased := repo.LeaseAgentJobs("agent-1")
	if len(leased) != 1 || !bytes.Equal(leased[0].PayloadJSON, secret) {
		t.Fatalf("Agent muss die entschlüsselte Nutzlast erhalten, got %d Jobs", len(leased))
	}
	if again := repo.LeaseAgentJobs("agent-1"); len(again) != 0 {
		t.Fatal("bereits geleaster Job darf nicht erneut ausgeliefert werden")
	}

	if err := repo.CompleteAgentJob("agent-other", job.ID, true, "ok"); err == nil {
		t.Fatal("fremder Agent darf den Job nicht quittieren")
	}
	tg := &Target{ID: "tg-1", TenantID: tn.ID, LastDeployStatus: "queued_for_agent:" + job.ID}
	repo.state.Targets[tg.ID] = tg
	if err := repo.CompleteAgentJob("agent-1", job.ID, true, "ok"); err != nil {
		t.Fatal(err)
	}
	if tg.LastDeployStatus != "ok: ok" || tg.LastDeployedAt == nil || tg.DeployedCertID != "cert-1" || tg.DeployedThumbprint != "ABC123" {
		t.Fatalf("Zielsystem nicht aus der Quittung aktualisiert: %q", tg.LastDeployStatus)
	}
	if err := repo.CompleteAgentJob("agent-1", job.ID, true, "ok"); err == nil {
		t.Fatal("doppelte Quittierung muss abgelehnt werden")
	}
	stored := repo.state.AgentJobs[job.ID]
	if len(stored.PayloadJSON) != 0 || stored.PayloadSealed != nil {
		t.Fatal("Nutzlast muss nach Abschluss gelöscht sein")
	}
}

func TestAgentJobOrphanedLeaseIsRedeliveredAndStaleJobsExpire(t *testing.T) {
	repo, tn, scope := newJobTestRepo(t)
	job := &AgentJob{TenantID: tn.ID, AgentID: "agent-1", JobType: "deploy_cert", PayloadJSON: []byte(`{"k":"v"}`)}
	if err := repo.EnqueueAgentJob(scope, job); err != nil {
		t.Fatal(err)
	}
	if len(repo.LeaseAgentJobs("agent-1")) != 1 {
		t.Fatal("Job muss geleast werden")
	}
	old := time.Now().UTC().Add(-agentJobLeaseTimeout - time.Minute)
	repo.state.AgentJobs[job.ID].LeasedAt = &old
	if len(repo.LeaseAgentJobs("agent-1")) != 1 {
		t.Fatal("verwaister Lease muss erneut ausgeliefert werden")
	}

	tg := &Target{ID: "tg-1", TenantID: tn.ID, LastDeployStatus: "queued_for_agent:" + job.ID}
	repo.state.Targets[tg.ID] = tg
	repo.state.AgentJobs[job.ID].CreatedAt = time.Now().UTC().Add(-agentJobMaxAge - time.Hour)
	repo.state.AgentJobs[job.ID].LeasedAt = &old
	if len(repo.LeaseAgentJobs("agent-1")) != 0 {
		t.Fatal("abgelaufener Job darf nicht mehr ausgeliefert werden")
	}
	if j := repo.state.AgentJobs[job.ID]; j.State != "expired" || j.PayloadSealed != nil {
		t.Fatalf("abgelaufener Job muss 'expired' und bereinigt sein, state=%s", j.State)
	}
	if !strings.HasPrefix(tg.LastDeployStatus, "error: ") || tg.DeployFailCount != 1 || tg.LastDeployedAt == nil {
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
		t.Fatalf("E-Mail-Änderung darf Sitzungen nicht entwerten (Version %d)", got.TokenVersion)
	}

	u, _ = repo.GetUserByID(a1.ID)
	u.PasswordHash = "neu"
	u.TokenVersion = 99 // Client-side manipulation must be ignored
	_ = repo.SaveUser(super, u)
	if got, _ := repo.GetUserByID(a1.ID); got.TokenVersion != 1 {
		t.Fatalf("Passwortwechsel muss Version auf 1 setzen, ist %d", got.TokenVersion)
	}

	u, _ = repo.GetUserByID(a1.ID)
	u.Disabled = true
	_ = repo.SaveUser(super, u)
	if got, _ := repo.GetUserByID(a1.ID); got.TokenVersion != 2 {
		t.Fatalf("Sperren muss Version erhöhen, ist %d", got.TokenVersion)
	}
}
