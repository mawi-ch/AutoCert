package api

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/deploy/connectors"
	"github.com/mawi-ch/AutoCert/internal/modules"
	"github.com/mawi-ch/AutoCert/internal/store"
)

const testDNSModule = `{
  "schema": 1, "kind": "dns", "id": "test.rest-dns", "version": "1.0.0", "name": "REST DNS", "publisher": "Test",
  "base_url": "https://dns-api.example.ch",
  "fields": [{"key": "zone", "label": {"de": "Zone", "en": "Zone"}, "required": true},
             {"key": "token", "label": {"de": "Token"}, "secret": true, "required": true}],
  "actions": {
    "present": [{"name": "create", "method": "POST", "path": "/records", "headers": {"X-Token": "{{cred.token|raw}}"},
                 "body": "{\"name\":{{rec.name|json}},\"value\":{{rec.value|json}}}", "extract": {"id": "json:id"}}],
    "cleanup": [{"name": "delete", "method": "DELETE", "path": "/records/{{var.id|url}}", "headers": {"X-Token": "{{cred.token|raw}}"}}]
  }
}`

func moduleZip(t *testing.T, manifest, sig string) map[string]string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	files := map[string]string{"module.json": manifest}
	if sig != "" {
		files["module.json.sig"] = sig
	}
	for n, c := range files {
		w, _ := zw.Create(n)
		_, _ = w.Write([]byte(c))
	}
	_ = zw.Close()
	return map[string]string{"zip_base64": base64.StdEncoding.EncodeToString(buf.Bytes())}
}

func TestModulesLifecycle(t *testing.T) {
	e := newRBACEnv(t)
	t.Cleanup(func() { modules.SetActive(nil) })

	for _, role := range []string{"tadmin", "pki", "gauditor"} {
		if code, _ := e.do(role, "POST", "/api/v1/modules/upload", moduleZip(t, testDNSModule, "")); code != 403 {
			t.Errorf("Upload als %s: erwartet 403, erhalten %d", role, code)
		}
		if code, _ := e.do(role, "GET", "/api/v1/modules", nil); code != 403 {
			t.Errorf("Liste als %s: erwartet 403, erhalten %d", role, code)
		}
	}
	if code, body := e.do("super", "POST", "/api/v1/modules/upload", moduleZip(t, strings.Replace(testDNSModule, `"schema": 1`, `"schema": 1, "run": "x"`, 1), "")); code != 400 {
		t.Errorf("ungültiges Modul: erwartet 400, erhalten %d %s", code, body)
	}
	if code, body := e.do("super", "POST", "/api/v1/modules/upload", moduleZip(t, testDNSModule, "")); code != 201 || !strings.Contains(body, `"status":"inactive"`) {
		t.Fatalf("Upload: %d %s", code, body)
	}
	// Inactive: not in the templates, a provider cannot be created.
	if _, body := e.do("pki", "GET", "/api/v1/dns-providers/templates", nil); strings.Contains(body, "module:test.rest-dns") {
		t.Error("inaktives Modul in den Vorlagen")
	}
	if code, body := e.do("super", "POST", "/api/v1/modules/test.rest-dns/activate", map[string]any{}); code != 400 || !strings.Contains(body, "module_unsigned_confirm") {
		t.Errorf("unsigniert ohne Bestätigung: %d %s", code, body)
	}
	if code, body := e.do("super", "POST", "/api/v1/modules/test.rest-dns/activate", map[string]any{"confirm_unsigned": true}); code != 200 || !strings.Contains(body, `"status":"active"`) {
		t.Fatalf("Aktivieren: %d %s", code, body)
	}
	if _, body := e.do("pki", "GET", "/api/v1/dns-providers/templates", nil); !strings.Contains(body, "module:test.rest-dns") {
		t.Error("aktives Modul fehlt in den Vorlagen")
	}
	prov := map[string]any{"name": "mod", "provider_code": "module:test.rest-dns", "credentials": map[string]string{"zone": "example.ch", "token": "geheim-token-1"}}
	if code, body := e.do("pki", "POST", "/api/v1/dns-providers", prov); code != 201 {
		t.Fatalf("Provider mit Modul: %d %s", code, body)
	}
	if code, _ := e.do("super", "POST", "/api/v1/modules/test.rest-dns/deactivate", nil); code != 409 {
		t.Errorf("Deaktivieren trotz Nutzung: erwartet 409, erhalten %d", code)
	}
	if code, _ := e.do("super", "DELETE", "/api/v1/modules/test.rest-dns", nil); code != 409 {
		t.Errorf("Entfernen trotz Nutzung: erwartet 409, erhalten %d", code)
	}

	// New, signed version: the old one keeps running until approval; with a trusted key no confirmation is needed.
	pub, priv, _ := ed25519.GenerateKey(nil)
	if code, body := e.do("super", "POST", "/api/v1/modules/keys", map[string]string{"name": "Test AG", "public_key_hex": hex.EncodeToString(pub)}); code != 201 {
		t.Fatalf("Schlüssel: %d %s", code, body)
	}
	v2 := strings.Replace(testDNSModule, `"1.0.0"`, `"1.1.0"`, 1)
	if code, body := e.do("super", "POST", "/api/v1/modules/upload", moduleZip(t, v2, modules.Sign(priv, []byte(v2)))); code != 201 || !strings.Contains(body, `"status":"update_pending"`) || !strings.Contains(body, `"signed_by":"Test AG"`) {
		t.Fatalf("Update: %d %s", code, body)
	}
	if m, _ := modules.Lookup(modules.KindDNS, "test.rest-dns"); m == nil || m.Version != "1.0.0" {
		t.Error("vor der Freigabe muss die alte Version aktiv bleiben")
	}
	if code, body := e.do("super", "POST", "/api/v1/modules/test.rest-dns/activate", nil); code != 200 {
		t.Fatalf("signiert aktivieren: %d %s", code, body)
	}
	if m, _ := modules.Lookup(modules.KindDNS, "test.rest-dns"); m == nil || m.Version != "1.1.0" {
		t.Error("neue Version nach Freigabe nicht aktiv")
	}
	if code, _ := e.do("super", "POST", "/api/v1/modules/import", map[string]string{"repo": "../evil", "tag": "v1"}); code != 400 && code != 502 {
		t.Errorf("ungültiges Repository: erwartet Fehler, erhalten %d", code)
	}
}

// Templates that offer site relay must name a connector the agent knows (regression: 11 types failed on the agent).
func TestSiteRelayTemplatesKnownToAgent(t *testing.T) {
	relay := connectors.RelayMap()
	for _, tpl := range buildTargetTemplates() {
		if _, ok := relay[tpl.Type]; tpl.SupportsSiteRelay && !ok {
			t.Errorf("%s offers site relay but the agent has no such connector", tpl.Type)
		}
	}
}

func TestTargetModuleAllowsSiteRelay(t *testing.T) {
	e := newRBACEnv(t)
	t.Cleanup(func() { modules.SetActive(nil) })

	const targetMod = `{
  "schema": 1, "kind": "target", "id": "test.relay-fw", "version": "1.0.0", "name": "Relay FW", "publisher": "Test",
  "base_url": "https://fw.example.ch",
  "fields": [{"key": "token", "label": {"de": "Token"}, "secret": true, "required": true}],
  "actions": {"deploy": [{"name": "push", "method": "POST", "path": "/cert", "headers": {"X-Auth": "{{cred.token|raw}}"}, "body": "{\"p\":{{cert.pem|json}}}"}]}
}`
	if code, body := e.do("super", "POST", "/api/v1/modules/upload", moduleZip(t, targetMod, "")); code != 201 {
		t.Fatalf("upload: %d %s", code, body)
	}
	if code, body := e.do("super", "POST", "/api/v1/modules/test.relay-fw/activate", map[string]any{"confirm_unsigned": true}); code != 200 {
		t.Fatalf("activate: %d %s", code, body)
	}
	super := store.AccessScope{IsSuperAdmin: true, TenantID: e.tenant.ID, Actor: "test"}
	nonRelay := &store.Agent{TenantID: e.tenant.ID, Name: "dc01", IsSiteRelay: false, Status: "online"}
	relayAg := &store.Agent{TenantID: e.tenant.ID, Name: "relay01", IsSiteRelay: true, Status: "online"}
	_ = e.plat.Repo.SaveAgent(super, nonRelay)
	_ = e.plat.Repo.SaveAgent(super, relayAg)

	if code, body := e.do("super", "POST", "/api/v1/targets", map[string]any{
		"name": "FW non-relay", "connector_type": "module:test.relay-fw", "execution_mode": "site_relay", "agent_id": nonRelay.ID,
		"credentials": map[string]string{"token": "sec"},
	}); code != 400 {
		t.Fatalf("expected non-site-relay agent to be rejected for site_relay target, got %d %s", code, body)
	}
	if code, body := e.do("super", "POST", "/api/v1/targets", map[string]any{
		"name": "FW relayed", "connector_type": "module:test.relay-fw", "execution_mode": "site_relay", "agent_id": relayAg.ID,
		"credentials": map[string]string{"token": "sec"},
	}); code != 201 {
		t.Fatalf("expected module target in site_relay mode to succeed, got %d %s", code, body)
	}
}
