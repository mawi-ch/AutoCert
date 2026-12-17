package deploy

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

type fakeConnector struct {
	typ    string
	called int
	lastCN string
	key    string
}

func (f *fakeConnector) Type() string                         { return f.typ }
func (f *fakeConnector) ValidateConfig(json.RawMessage) error { return nil }
func (f *fakeConnector) Deploy(_ context.Context, b CertBundle, _ json.RawMessage, creds json.RawMessage) (*DeployResult, error) {
	f.called++
	f.lastCN = b.CommonName
	var c map[string]string
	_ = json.Unmarshal(creds, &c)
	f.key = c["secret"]
	return &DeployResult{
		ObjectName:  b.CommonName,
		MessageKey:  "msg.deploy.ok_ssh_reload",
		MessageArgs: []any{f.typ},
		DeployedAt:  time.Now().UTC(),
	}, nil
}

func TestDeployEngineDirectFallbackAgentAndIsolation(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	tenA, _ := repo.CreateTenant(super, "ten-a", "Tenant A", "a@test.ch")
	tenB, _ := repo.CreateTenant(super, "ten-b", "Tenant B", "b@test.ch")
	scopeA := store.AccessScope{TenantID: tenA.ID, Actor: "op"}

	certKeyA, _ := vault.SealTenantSecret(tenA.ID, tenA.WrappedDEK, "cert_key", "c1", []byte("KEY-A"))
	_ = repo.SaveCertificate(scopeA, &store.Certificate{
		ID:               "c1",
		TenantID:         tenA.ID,
		Name:             "web-cert",
		CommonName:       "web.test.ch",
		CertPEM:          "CERT-A",
		ChainPEM:         "CHAIN-A",
		PrivateKeySealed: certKeyA,
	})
	_ = repo.SaveCertificate(store.AccessScope{TenantID: tenB.ID, Actor: "op"}, &store.Certificate{
		ID:         "c-b",
		TenantID:   tenB.ID,
		CommonName: "b.test.ch",
		CertPEM:    "CERT-B",
	})

	eng := NewEngine(repo, vault, audit.NewLogger("", ""))
	directConn := &fakeConnector{typ: "fake_direct"}
	eng.Register(directConn)
	fallbackConn := &fakeConnector{typ: "module:test.mod"}
	eng.Fallback = func(ct string) (TargetConnector, bool) {
		if ct == "module:test.mod" {
			return fallbackConn, true
		}
		return nil, false
	}

	credBlob, _ := vault.SealTenantSecret(tenA.ID, tenA.WrappedDEK, "target_cred", "tg1", []byte(`{"secret":"top-sec"}`))
	_ = repo.SaveTarget(scopeA, &store.Target{
		ID:                "tg1",
		TenantID:          tenA.ID,
		Name:              "Direct Target",
		ConnectorType:     "fake_direct",
		ExecutionMode:     "direct",
		AssignedCertID:    "c1",
		CredentialsSealed: credBlob,
		Enabled:           true,
	})

	res, err := eng.DeployToTarget(context.Background(), scopeA, "tg1")
	if err != nil || directConn.called != 1 || directConn.lastCN != "web.test.ch" || directConn.key != "top-sec" {
		t.Fatalf("direct deploy failed: res=%+v conn=%+v err=%v", res, directConn, err)
	}

	// Module fallback
	_ = repo.SaveTarget(scopeA, &store.Target{
		ID:             "tg-mod",
		TenantID:       tenA.ID,
		Name:           "Mod Target",
		ConnectorType:  "module:test.mod",
		ExecutionMode:  "direct",
		AssignedCertID: "c1",
		Enabled:        true,
	})
	if _, err := eng.DeployToTarget(context.Background(), scopeA, "tg-mod"); err != nil || fallbackConn.called != 1 {
		t.Fatalf("fallback deploy failed: called=%d err=%v", fallbackConn.called, err)
	}

	// Agent local queuing
	ag := &store.Agent{ID: "ag1", TenantID: tenA.ID, Name: "Agent 1"}
	_ = repo.SaveAgent(scopeA, ag)
	_ = repo.SaveTarget(scopeA, &store.Target{
		ID:             "tg-ag",
		TenantID:       tenA.ID,
		Name:           "Agent Target",
		ConnectorType:  "agent_linux",
		ExecutionMode:  "agent_local",
		AgentID:        ag.ID,
		AssignedCertID: "c1",
		Enabled:        true,
	})
	agRes, err := eng.DeployToTarget(context.Background(), scopeA, "tg-ag")
	if err != nil || agRes.ObjectName == "" {
		t.Fatalf("agent queue failed: res=%+v err=%v", agRes, err)
	}
	leased := repo.LeaseAgentJobs(ag.ID)
	if len(leased) != 1 || !strings.Contains(string(leased[0].PayloadJSON), "KEY-A") {
		t.Fatalf("expected leased job with bundle payload, got %+v", leased)
	}

	// Cross-tenant cert rejected even when called with super scope
	_ = repo.SaveTarget(scopeA, &store.Target{
		ID:             "tg-x",
		TenantID:       tenA.ID,
		ConnectorType:  "fake_direct",
		ExecutionMode:  "direct",
		AssignedCertID: "c-b",
	})
	if _, err := eng.DeployToTarget(context.Background(), super, "tg-x"); err != store.ErrTenantAccessDenied {
		t.Fatalf("expected ErrTenantAccessDenied for cross-tenant cert, got %v", err)
	}

	// Missing cert rejected
	_ = repo.SaveTarget(scopeA, &store.Target{ID: "tg-empty", TenantID: tenA.ID, ConnectorType: "fake_direct"})
	if _, err := eng.DeployToTarget(context.Background(), scopeA, "tg-empty"); err == nil {
		t.Fatal("expected error when no certificate is assigned")
	}
}
