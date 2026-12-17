package acmeclient

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/agent"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestAgentDNSSolverQueuesJobAndWaitsForAck(t *testing.T) {
	agentDNSPoll, agentDNSTimeout = 20*time.Millisecond, 2*time.Second
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	tn, err := repo.CreateTenant(super, "kunde-a", "Kunde A", "a@example.ch")
	if err != nil {
		t.Fatal(err)
	}
	scope := store.AccessScope{TenantID: tn.ID, Actor: "test"}
	if err := repo.SaveAgent(scope, &store.Agent{ID: "ag-1", TenantID: tn.ID, Name: "dc01"}); err != nil {
		t.Fatal(err)
	}

	s, err := NewSolver("agent_windows_dns", []byte(`{"agent_id":"ag-1","zone":"corp.example.ch"}`))
	if err != nil {
		t.Fatal(err)
	}
	a := s.(*agentDNSSolver)
	a.repo, a.tenantID = repo, tn.ID

	// Fake agent: acknowledges the first job, fails the second.
	got := make(chan agent.DNSTXTRequest, 2)
	go func() {
		for n := 0; n < 2; {
			for _, j := range repo.LeaseAgentJobs("ag-1") {
				var q agent.DNSTXTRequest
				_ = json.Unmarshal(j.PayloadJSON, &q)
				got <- q
				_ = repo.CompleteAgentJob("ag-1", j.ID, n == 0, "access denied", nil)
				n++
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	if err := a.PresentTXT(context.Background(), "_acme-challenge.www.corp.example.ch.", "tok_123"); err != nil {
		t.Fatal(err)
	}
	if q := <-got; q.Action != "present" || q.Name != "_acme-challenge.www" || q.Zone != "corp.example.ch" || q.Value != "tok_123" {
		t.Fatalf("unexpected job: %+v", q)
	}
	if err := a.CleanUpTXT(context.Background(), "_acme-challenge.www.corp.example.ch", "tok_123"); err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("want agent error, got %v", err)
	}
	if err := a.PresentTXT(context.Background(), "_acme-challenge.other.ch", "x"); err == nil {
		t.Fatal("name outside the zone accepted")
	}
	// An agent of another tenant never gets the job.
	b := &agentDNSSolver{AgentID: "ag-foreign", Zone: "corp.example.ch", repo: repo, tenantID: tn.ID}
	if err := b.PresentTXT(context.Background(), "_acme-challenge.corp.example.ch", "x"); err == nil {
		t.Fatal("job for an unknown agent accepted")
	}
}
