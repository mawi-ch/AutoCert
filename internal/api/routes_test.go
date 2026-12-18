package api

import (
	"crypto/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/acmeserver"
	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/config"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/revocation"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestListenerIsolation(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	auditLog := audit.NewLogger("", "cef")
	pkiEng := pki.NewEngine(repo, vault, "http://localhost:8080")
	_, loNet, _ := net.ParseCIDR("127.0.0.1/32")

	plat := &Platform{
		Cfg: &config.ServerConfig{
			BaseDomain:       "localhost",
			AdminListenAddr:  ":8443",
			EnrollListenAddr: ":8444",
			CRLListenAddr:    ":8080",
			AdminIPAllowlist: []*net.IPNet{loNet},
		},
		Vault:      vault,
		Repo:       repo,
		Audit:      auditLog,
		Auth:       auth.NewManager(kek, repo, vault),
		Bruteforce: auth.NewBruteforceGuard(5, 15),
		PKI:        pkiEng,
		Revocation: revocation.NewService(repo, pkiEng),
		ACMEServer: acmeserver.NewServer("https://localhost:8444", repo, vault, pkiEng, auditLog),
	}

	enrollHandler := plat.BuildEnrollmentHandler()
	agentHandler := plat.BuildAgentHandler()
	crlHandler := plat.BuildPublicPKIHandler()

	// Make sure admin routes (/api/v1/tenants) do not exist on ports 8444, 8446 and 8080!
	for name, h := range map[string]http.Handler{"enroll-8444": enrollHandler, "agent-8446": agentHandler, "crl-8080": crlHandler} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("security violation: admin route answered on %s with status %d instead of 404", name, rec.Code)
		}
	}
}

func TestFirewallRuleGeneration(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	ten, err := repo.CreateTenant(super, "fw-test", "FW Test AG", "fw@test.ch")
	if err != nil {
		t.Fatal(err)
	}
	scope := store.AccessScope{TenantID: ten.ID, Actor: "test"}
	_ = repo.SaveTarget(scope, &store.Target{
		TenantID:      ten.ID,
		Name:          "FW01",
		ConnectorType: "fortigate",
		ExecutionMode: "direct",
		ConfigJSON:    []byte(`{"base_url":"https://10.50.0.1:8443"}`),
	})
	_ = repo.SaveAgent(scope, &store.Agent{
		TenantID:    ten.ID,
		Name:        "Relay01",
		Hostname:    "relay01.example.com",
		IsSiteRelay: true,
	})

	_, cidr, _ := net.ParseCIDR("10.0.0.0/8")
	cfg := &config.ServerConfig{
		BaseDomain:       "pki.example.com",
		AdminListenAddr:  ":8443",
		EnrollListenAddr: ":8444",
		CRLListenAddr:    ":8080",
		AdminIPAllowlist: []*net.IPNet{cidr},
	}

	mOff := BuildFirewallMatrix(cfg, repo, scope, false, i18n.DE)
	if mOff.InboundCount != 5 || mOff.OutboundCount != 2 || mOff.AgentsCount != 1 { // outbound: target + agent updates (GitHub)
		t.Fatalf("unexpected rule count with winCA=false: inbound=%d outbound=%d agents=%d", mOff.InboundCount, mOff.OutboundCount, mOff.AgentsCount)
	}
	mOn := BuildFirewallMatrix(cfg, repo, scope, true, i18n.DE)
	if mOn.InboundCount != 6 {
		t.Fatalf("expected 6 active inbound rules with winCA=true + 1 agent (5-port isolation), got: %d", mOn.InboundCount)
	}
	// A saved, not yet bound port appears with restart_pending.
	if err := repo.UpdateSystemSettings(store.AccessScope{IsSuperAdmin: true, Actor: "test"}, store.SystemRuntimeSettings{
		PublicACMEEnabled: true, InternalPKIEnabled: true, EnrollListenAddr: ":9444",
	}); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, r := range BuildFirewallMatrix(cfg, repo, scope, false, i18n.DE).Rules {
		if r.Direction != "inbound" {
			continue
		}
		pending := r.Status == "restart_pending"
		if strings.HasPrefix(r.PortProto, "9444/") != pending {
			t.Fatalf("rule %s %s: status=%s", r.ID, r.PortProto, r.Status)
		}
		found = found || pending
	}
	if !found {
		t.Fatal("port 9444 missing in the matrix")
	}
}

// Unauthenticated clients must not be able to grow the audit log without limit.
func TestUnauthenticatedFailuresDoNotFloodAudit(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	auditLog := audit.NewLogger("", "cef")
	plat := &Platform{Cfg: &config.ServerConfig{}, Vault: vault, Repo: repo, Audit: auditLog,
		Auth: auth.NewManager(kek, repo, vault), Bruteforce: auth.NewBruteforceGuard(5, 15)}

	agentAuth := plat.withAgentMTLS(func(http.ResponseWriter, *http.Request) { t.Fatal("must not pass") })
	for range 50 {
		req := httptest.NewRequest(http.MethodGet, "/agent/v1/x/ping", nil)
		req.RemoteAddr = "203.0.113.9:1"
		req.SetPathValue("agentID", "x")
		agentAuth(httptest.NewRecorder(), req)
	}
	for range 50 {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"nobody","password":"wrong-password"}`))
		req.RemoteAddr = "203.0.113.9:1"
		plat.handleLogin(httptest.NewRecorder(), req)
	}
	// 5 agent failures + 5 failed logins + 1 lock event.
	if n := len(auditLog.All()); n > 11 {
		t.Fatalf("audit log grew to %d entries from unauthenticated requests", n)
	}
}
