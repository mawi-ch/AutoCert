package api

import (
	"testing"

	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestIISNonSNIBindingConflict(t *testing.T) {
	e := newRBACEnv(t)
	scope := store.AccessScope{TenantID: e.tenant.ID, Actor: "test"}
	ag := &store.Agent{TenantID: e.tenant.ID, Name: "iis01", Status: "online"}
	if err := e.plat.Repo.SaveAgent(scope, ag); err != nil {
		t.Fatal(err)
	}
	iis := func(name, cfg, certID string) *store.Target {
		return &store.Target{ID: store.NewUUID(), TenantID: e.tenant.ID, Name: name, ConnectorType: "agent_windows_iis",
			ExecutionMode: "agent_local", AgentID: ag.ID, ConfigJSON: []byte(cfg), AssignedCertID: certID, Enabled: true}
	}
	first := iis("site-a", `{"site_name":"A"}`, e.certID)
	if err := e.plat.Repo.SaveTarget(scope, first); err != nil {
		t.Fatal(err)
	}

	if got := e.plat.iisBindingConflict(scope, iis("site-b", `{"site_name":"B","port":443}`, "other-cert")); got != "site-a" {
		t.Fatalf("second non-SNI binding on 0.0.0.0:443 with another certificate must conflict, got %q", got)
	}
	for name, tg := range map[string]*store.Target{
		"same cert":   iis("site-b", `{"site_name":"B"}`, e.certID),
		"sni":         iis("site-b", `{"site_name":"B","host_header":"b.example.ch"}`, "other-cert"),
		"other port":  iis("site-b", `{"site_name":"B","port":8443}`, "other-cert"),
		"winrm store": {ID: store.NewUUID(), TenantID: e.tenant.ID, ConnectorType: "winrm", ConfigJSON: []byte(`{"host":"iis01","role":"store"}`), AssignedCertID: "other-cert"},
	} {
		if got := e.plat.iisBindingConflict(scope, tg); got != "" {
			t.Errorf("%s: unexpected conflict with %q", name, got)
		}
	}
}
