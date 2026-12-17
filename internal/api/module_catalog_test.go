package api

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/modules"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestBundledModulesSignedAndComplete(t *testing.T) {
	cat, err := bundledCatalog()
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, e := range cat.Modules {
		data, err := bundledModule(e)
		if err != nil {
			t.Fatalf("%s: %v", e.ID, err)
		}
		pkg, err := modules.ReadZip(data)
		if err != nil {
			t.Fatalf("%s: %v", e.ID, err)
		}
		if !modules.Verify(modules.OfficialKeyHex, pkg.Manifest, pkg.Signature) {
			t.Errorf("%s: not signed with the official key", e.ID)
		}
		kinds[e.ID] = e.Kind
	}
	check := func(m map[string]string, kind string) {
		for from, code := range m {
			id, _ := modules.IDFromCode(code)
			if kinds[id] != kind {
				t.Errorf("legacy type %s maps to %s, which is not a bundled %s module", from, code, kind)
			}
		}
	}
	check(legacyTargetModules, modules.KindTarget)
	check(legacyDNSModules, modules.KindDNS)
}

func TestSetupOfficialModulesMigratesLegacyTypes(t *testing.T) {
	e := newRBACEnv(t)
	t.Cleanup(func() { modules.SetActive(nil) })
	repo, tn := e.plat.Repo, e.tenant
	scope := store.AccessScope{TenantID: tn.ID, Actor: "test"}

	if err := repo.SaveTarget(scope, &store.Target{ID: "t-fg", TenantID: tn.ID, Name: "fw01", ConnectorType: "fortigate", ExecutionMode: "direct",
		ConfigJSON: json.RawMessage(`{"base_url":"https://fw01.example.ch"}`), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveTarget(scope, &store.Target{ID: "t-ssh", TenantID: tn.ID, Name: "web", ConnectorType: "ssh_nginx", ExecutionMode: "direct",
		ConfigJSON: json.RawMessage(`{}`), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	creds, _ := json.Marshal(map[string]string{"server_url": "https://pdns.example.ch", "zone": "example.ch", "api_key": "k-1"})
	sealed, err := e.plat.Vault.SealTenantSecret(tn.ID, tn.WrappedDEK, "dns_creds", "d-pdns", creds)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveDNSProvider(scope, &store.DNSProvider{ID: "d-pdns", TenantID: tn.ID, Name: "pdns", ProviderCode: "infoblox", CredentialsSealed: sealed}); err != nil {
		t.Fatal(err)
	}

	SetupOfficialModules(repo, e.plat.Audit)
	SetupOfficialModules(repo, e.plat.Audit) // idempotent

	if tg, _ := repo.GetTarget(scope, "t-fg"); tg.ConnectorType != "module:autocert.fortigate" {
		t.Errorf("fortigate target not migrated: %s", tg.ConnectorType)
	}
	if tg, _ := repo.GetTarget(scope, "t-ssh"); tg.ConnectorType != "ssh_nginx" {
		t.Errorf("built-in target changed: %s", tg.ConnectorType)
	}
	dp, _ := repo.GetDNSProvider(scope, "d-pdns")
	if dp.ProviderCode != "module:autocert.powerdns" {
		t.Errorf("infoblox provider not migrated: %s", dp.ProviderCode)
	}
	plain, err := e.plat.Vault.OpenTenantSecret(tn.ID, tn.WrappedDEK, "dns_creds", dp.ID, dp.CredentialsSealed)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	_ = json.Unmarshal(plain, &got)
	if got["base_url"] != "https://pdns.example.ch" || got["server_url"] != "" || got["api_key"] != "k-1" {
		t.Errorf("credentials not renamed: %v", got)
	}

	super := systemScope()
	for id, wantActive := range map[string]bool{"autocert.fortigate": true, "autocert.powerdns": true, "autocert.cloudflare": false} {
		m, err := repo.GetModule(super, id)
		if err != nil {
			t.Fatalf("%s not installed: %v", id, err)
		}
		if (m.ActiveManifest != nil) != wantActive {
			t.Errorf("%s: active=%v, want %v", id, m.ActiveManifest != nil, wantActive)
		}
		if m.Source != "bundled" || !officiallySigned(m) {
			t.Errorf("%s: source %q, officially signed %v", id, m.Source, officiallySigned(m))
		}
	}
}

func TestModuleCatalogFallsBackToBundled(t *testing.T) {
	e := newRBACEnv(t)
	t.Cleanup(func() { modules.SetActive(nil) })

	if code, _ := e.do("tadmin", "GET", "/api/v1/modules/catalog", nil); code != 403 {
		t.Errorf("catalog as tenant admin: want 403, got %d", code)
	}
	if code, _ := e.do("super", "PUT", "/api/v1/modules/catalog", map[string]string{"url": "http://mirror.example/catalog.json"}); code != 400 {
		t.Errorf("http catalog URL: want 400, got %d", code)
	}
	// Unreachable mirror: the bundled catalog is shown and used.
	if code, body := e.do("super", "PUT", "/api/v1/modules/catalog", map[string]string{"url": "https://127.0.0.1:1/modules/catalog.json"}); code != 204 {
		t.Fatalf("set catalog URL: %d %s", code, body)
	}
	code, body := e.do("super", "GET", "/api/v1/modules/catalog", nil)
	if code != 200 || !strings.Contains(body, `"source":"bundled"`) || !strings.Contains(body, `"error"`) || !strings.Contains(body, `"id":"autocert.desec"`) {
		t.Fatalf("catalog: %d %.300s", code, body)
	}
	code, body = e.do("super", "POST", "/api/v1/modules/catalog/autocert.desec/install", nil)
	if code != 201 || !strings.Contains(body, `"signed_by":"AutoCert official"`) || !strings.Contains(body, `"status":"inactive"`) {
		t.Fatalf("install from catalog: %d %.300s", code, body)
	}
	if code, _ := e.do("super", "POST", "/api/v1/modules/catalog/autocert.unknown/install", nil); code != 404 {
		t.Errorf("unknown catalog module: want 404, got %d", code)
	}
	_, body = e.do("super", "GET", "/api/v1/modules", nil)
	if !strings.Contains(body, `"builtin":true`) || !strings.Contains(body, modules.OfficialKeyHex) {
		t.Errorf("official key missing from the key list: %.300s", body)
	}
}

func TestBulkModuleUpdateAndActivatePending(t *testing.T) {
	e := newRBACEnv(t)
	t.Cleanup(func() { modules.SetActive(nil) })

	if code, _ := e.do("tadmin", "POST", "/api/v1/modules/catalog/update-all", nil); code != 403 {
		t.Errorf("bulk update as tenant admin: want 403, got %d", code)
	}
	if code, _ := e.do("tadmin", "POST", "/api/v1/modules/activate-pending", nil); code != 403 {
		t.Errorf("bulk activate as tenant admin: want 403, got %d", code)
	}

	// Unreachable mirror falls back to bundled catalog.
	if code, body := e.do("super", "PUT", "/api/v1/modules/catalog", map[string]string{"url": "https://127.0.0.1:1/modules/catalog.json"}); code != 204 {
		t.Fatalf("set catalog URL: %d %s", code, body)
	}

	super := systemScope()
	// Install an older active version of autocert.fortigate (signed via bundled manifest) and an unsigned pending module.
	cat, err := bundledCatalog()
	if err != nil {
		t.Fatal(err)
	}
	var fgEntry modules.CatalogEntry
	for _, ce := range cat.Modules {
		if ce.ID == "autocert.fortigate" {
			fgEntry = ce
			break
		}
	}
	fgData, err := bundledModule(fgEntry)
	if err != nil {
		t.Fatal(err)
	}
	fgPkg, err := modules.ReadZip(fgData)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.plat.Repo.SaveModule(super, &store.Module{
		ID: "autocert.fortigate", Kind: modules.KindTarget, Version: "0.0.1", Name: "Fortinet FortiGate", Publisher: "AutoCert",
		Manifest: fgPkg.Manifest, Signature: fgPkg.Signature,
		ActiveManifest: fgPkg.Manifest, ActiveVersion: "0.0.1",
	}); err != nil {
		t.Fatal(err)
	}

	code, body := e.do("super", "POST", "/api/v1/modules/catalog/update-all", nil)
	if code != 200 || !strings.Contains(body, `"autocert.fortigate"`) {
		t.Fatalf("update-all failed: %d %s", code, body)
	}
	// Uninstalled modules must stay uninstalled.
	if _, err := e.plat.Repo.GetModule(super, "autocert.desec"); err == nil {
		t.Error("update-all should not install previously uninstalled modules")
	}

	// Stage an unsigned pending update that must be skipped by bulk activation.
	unsignedManifest := []byte(`{"schema":1,"kind":"dns","id":"test.unsigned","version":"0.2.0","name":"Unsigned","publisher":"Test","base_url":"https://example.com","fields":[{"key":"k","label":{"en":"K"}}],"actions":{"present":[{"name":"p","method":"GET","path":"/"}],"cleanup":[{"name":"c","method":"GET","path":"/"}]}}`)
	unsignedOld := []byte(`{"schema":1,"kind":"dns","id":"test.unsigned","version":"0.1.0","name":"Unsigned","publisher":"Test","base_url":"https://example.com","fields":[{"key":"k","label":{"en":"K"}}],"actions":{"present":[{"name":"p","method":"GET","path":"/"}],"cleanup":[{"name":"c","method":"GET","path":"/"}]}}`)
	if err := e.plat.Repo.SaveModule(super, &store.Module{
		ID: "test.unsigned", Kind: modules.KindDNS, Version: "0.2.0", Name: "Unsigned", Publisher: "Test",
		Manifest: unsignedManifest, ActiveManifest: unsignedOld, ActiveVersion: "0.1.0",
	}); err != nil {
		t.Fatal(err)
	}

	code, body = e.do("super", "POST", "/api/v1/modules/activate-pending", nil)
	if code != 200 {
		t.Fatalf("activate-pending failed: %d %s", code, body)
	}
	if !strings.Contains(body, `"autocert.fortigate"`) || !strings.Contains(body, `"test.unsigned"`) {
		t.Fatalf("unexpected activate-pending response: %s", body)
	}
	fgAfter, _ := e.plat.Repo.GetModule(super, "autocert.fortigate")
	if fgAfter.ActiveVersion != fgEntry.Version {
		t.Errorf("fortigate ActiveVersion = %q, want %q", fgAfter.ActiveVersion, fgEntry.Version)
	}
	unAfter, _ := e.plat.Repo.GetModule(super, "test.unsigned")
	if unAfter.ActiveVersion != "0.1.0" {
		t.Errorf("unsigned module must stay on 0.1.0, got %q", unAfter.ActiveVersion)
	}
}

// Older versions stored the manifest as a json.RawMessage (compacted, & escaped as \u0026), which broke the signature
// after a restart. godaddy contains such a character.
func TestModuleManifestBytesSurviveSaveAndAreRepaired(t *testing.T) {
	e := newRBACEnv(t)
	t.Cleanup(func() { modules.SetActive(nil) })
	SetupOfficialModules(e.plat.Repo, e.plat.Audit)
	super := store.AccessScope{IsSuperAdmin: true}
	m, err := e.plat.Repo.GetModule(super, "autocert.godaddy")
	if err != nil || !officiallySigned(m) || !bytes.ContainsAny(m.Manifest, "&<>") {
		t.Fatalf("bundled module not signed: %v", err)
	}

	// New format: a JSON round trip keeps the signed bytes.
	raw, _ := json.Marshal(m)
	var back store.Module
	if err := json.Unmarshal(raw, &back); err != nil || !officiallySigned(&back) {
		t.Fatalf("manifest bytes changed by a save: %v", err)
	}

	// Legacy format, written exactly as before; the startup repair restores the signed bytes.
	raw = mustJSON(t, struct {
		ID        string          `json:"id"`
		Manifest  json.RawMessage `json:"manifest"`
		Signature string          `json:"signature"`
	}{m.ID, json.RawMessage(m.Manifest), m.Signature})
	var old store.Module
	if err := json.Unmarshal(raw, &old); err != nil || officiallySigned(&old) {
		t.Fatalf("test setup: legacy manifest should not verify: %v", err)
	}
	legacy := *m
	legacy.Manifest, legacy.ActiveManifest = old.Manifest, old.Manifest
	if err := e.plat.Repo.SaveModule(super, &legacy); err != nil {
		t.Fatal(err)
	}
	SetupOfficialModules(e.plat.Repo, e.plat.Audit)
	fixed, _ := e.plat.Repo.GetModule(super, "autocert.godaddy")
	if !officiallySigned(fixed) || string(fixed.ActiveManifest) != string(fixed.Manifest) {
		t.Fatal("legacy manifest not repaired")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
