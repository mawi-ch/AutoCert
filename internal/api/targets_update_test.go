package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/store"
)

// Editing a target: same permission as creating (the new host gets the key), empty credential fields keep the
// stored secret, stored secrets never come back, and a changed connection forgets what was rolled out.
func TestUpdateTarget(t *testing.T) {
	e := newRBACEnv(t)
	code, out := e.do("pki", "POST", "/api/v1/targets", map[string]any{
		"name": "hook", "connector_type": "cloud_webhook", "assigned_cert_id": e.certID,
		"config":      map[string]string{"provider": "signed_webhook", "url": "https://old.example/hook"},
		"credentials": map[string]string{"hmac_secret": "old-secret-value", "token": "tok-1"},
	})
	if code != 201 {
		t.Fatalf("create: %d %s", code, out)
	}
	var created struct{ ID string }
	_ = json.Unmarshal([]byte(out), &created)
	scope := store.AccessScope{TenantID: e.tenant.ID, Actor: "test"}
	tg, _ := e.plat.Repo.GetTarget(scope, created.ID)
	tg.DeployedCertID, tg.LastDeployStatus = e.certID, "ok: done"
	if err := e.plat.Repo.SaveTarget(scope, tg); err != nil {
		t.Fatal(err)
	}

	path := "/api/v1/targets/" + created.ID
	update := map[string]any{
		"name": "hook-neu", "execution_mode": "direct",
		"config":      map[string]string{"provider": "signed_webhook", "url": "https://new.example/hook"},
		"credentials": map[string]string{"hmac_secret": "", "token": "tok-2"},
		// Ignored: the type and the assignment cannot be changed here.
		"connector_type": "ssh_nginx", "assigned_cert_id": "",
	}
	for role, want := range map[string]int{"tauditor": 403, "deploy": 403, "gauditor": 403} {
		if code, out := e.do(role, "PUT", path, update); code != want {
			t.Errorf("update as %s: want %d, got %d (%s)", role, want, code, out)
		}
	}
	code, out = e.do("pki", "PUT", path, update)
	if code != 200 {
		t.Fatalf("update as pki: %d %s", code, out)
	}
	if strings.Contains(out, "old-secret-value") || strings.Contains(out, "tok-2") || strings.Contains(out, "credentials_sealed") {
		t.Errorf("response leaks credentials: %s", out)
	}

	tg, _ = e.plat.Repo.GetTarget(scope, created.ID)
	if tg.Name != "hook-neu" || tg.ConnectorType != "cloud_webhook" || tg.AssignedCertID != e.certID {
		t.Errorf("name/type/assignment: %+v", tg)
	}
	if !strings.Contains(string(tg.ConfigJSON), "new.example") {
		t.Errorf("config not updated: %s", tg.ConfigJSON)
	}
	if tg.DeployedCertID != "" || tg.LastDeployStatus != "" {
		t.Errorf("rollout state kept after a connection change: %q %q", tg.DeployedCertID, tg.LastDeployStatus)
	}
	raw, err := e.plat.Vault.OpenTenantSecret(e.tenant.ID, e.tenant.WrappedDEK, "target_cred", tg.ID, tg.CredentialsSealed)
	if err != nil {
		t.Fatal(err)
	}
	var creds map[string]string
	_ = json.Unmarshal(raw, &creds)
	if creds["hmac_secret"] != "old-secret-value" || creds["token"] != "tok-2" {
		t.Errorf("credentials not merged: %v", creds)
	}

	if code, _ := e.do("pki", "PUT", "/api/v1/targets/does-not-exist", update); code != 404 {
		t.Errorf("unknown target: want 404, got %d", code)
	}
}

func TestMergeCreds(t *testing.T) {
	out, replaced, err := mergeCreds(map[string]any{"a": "1", "b": "2"}, json.RawMessage(`{"a":"","b":"3","c":"4"}`))
	if err != nil || string(out) != `{"a":"1","b":"3","c":"4"}` || strings.Join(replaced, ",") != "b,c" {
		t.Errorf("got %s %v %v", out, replaced, err)
	}
	if _, _, err := mergeCreds(map[string]any{}, json.RawMessage(`[1]`)); err == nil {
		t.Error("non-object credentials must fail")
	}
}

// The last deployment message is stored as a key and reaches each caller in their language; the key itself never does.
func TestTargetDeployMessageLocalized(t *testing.T) {
	e := newRBACEnv(t)
	code, out := e.do("pki", "POST", "/api/v1/targets", map[string]any{
		"name": "hook", "connector_type": "cloud_webhook", "assigned_cert_id": e.certID,
		"config": map[string]string{"provider": "signed_webhook", "url": "https://hook.example/x"},
	})
	if code != 201 {
		t.Fatalf("create: %d %s", code, out)
	}
	var created store.Target
	_ = json.Unmarshal([]byte(out), &created)
	super := store.AccessScope{IsSuperAdmin: true}
	tg, _ := e.plat.Repo.GetTarget(super, created.ID)
	text := store.Text("msg.deploy.winrm_creds_missing")
	tg.LastDeployStatus, tg.LastDeployText = "error", &text
	if err := e.plat.Repo.SaveTarget(super, tg); err != nil {
		t.Fatal(err)
	}
	for lang, want := range map[string]string{"de": "WinRM braucht Benutzername und Passwort", "en": "WinRM needs a user name and password"} {
		req := httptest.NewRequest("GET", "/api/v1/targets", nil)
		req.RemoteAddr = "10.0.0.7:4444"
		req.Header.Set("Authorization", "Bearer "+e.tokens["pki"])
		req.Header.Set("X-Tenant-ID", e.tenant.ID)
		req.Header.Set("Accept-Language", lang)
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		body := rec.Body.String()
		if !strings.Contains(body, `"last_deploy_message":"`+want+`"`) || strings.Contains(body, "last_deploy_text") {
			t.Fatalf("%s: want translated message only, got %s", lang, body)
		}
	}
}

func TestAgentTextAllowed(t *testing.T) {
	ok := store.Text("msg.deploy.ok_agent_linux")
	for _, bad := range []*store.I18nText{
		nil,
		{Key: "msg.api.unauthorized"},      // not a deploy message
		{Key: "msg.deploy.does_not_exist"}, // unknown key
		{Key: "msg.deploy.raw", Args: []string{strings.Repeat("x", 2001)}},
	} {
		if agentTextAllowed(bad) {
			t.Fatalf("must be rejected: %+v", bad)
		}
	}
	if !agentTextAllowed(&ok) {
		t.Fatal("a known deploy message must be accepted")
	}
}
