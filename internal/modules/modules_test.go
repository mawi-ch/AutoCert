package modules

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/netguard"
)

// target: login -> extract token -> upload certificate; base URL and TLS exception come from the configuration.
const targetManifest = `{
  "schema": 1, "kind": "target", "id": "test.rest-target", "version": "1.0.0",
  "name": "REST Target", "publisher": "Test",
  "config_fields": [
    {"key": "base_url", "label": {"de": "Adresse", "en": "Address"}, "required": true},
    {"key": "insecure_skip_tls", "label": {"de": "TLS nicht prüfen", "en": "Skip TLS"}, "type": "checkbox"}
  ],
  "fields": [
    {"key": "user", "label": {"de": "Benutzer"}, "required": true},
    {"key": "password", "label": {"de": "Passwort"}, "secret": true, "required": true}
  ],
  "actions": {"deploy": [
    {"name": "login", "method": "POST", "path": "/api/login",
     "body": "{\"user\":{{cred.user|json}},\"password\":{{cred.password|json}}}", "extract": {"token": "json:data.token"}},
    {"name": "upload", "method": "PUT", "path": "/api/certs/{{cert.name|url}}",
     "headers": {"Authorization": "Bearer {{var.token|raw}}"},
     "body": "{\"pem\":{{cert.fullchain|json}}}", "expect_status": [201]}
  ]}
}`

func mutate(t *testing.T, f func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(targetManifest), &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	b, _ := json.Marshal(m)
	return b
}

func deploySteps(m map[string]any) []any { return m["actions"].(map[string]any)["deploy"].([]any) }
func step(m map[string]any, i int) map[string]any {
	return deploySteps(m)[i].(map[string]any)
}

func TestParseRejects(t *testing.T) {
	if _, err := Parse([]byte(targetManifest)); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	cases := map[string]func(m map[string]any){
		"unbekanntes Feld":           func(m map[string]any) { m["exec"] = "rm -rf /" },
		"foreign host in the path":   func(m map[string]any) { step(m, 0)["path"] = "//evil.example/x" },
		"absolute URL":               func(m map[string]any) { step(m, 0)["path"] = "https://evil.example/x" },
		"path with ..":               func(m map[string]any) { step(m, 0)["path"] = "/a/../b" },
		"undeklariertes Feld":        func(m map[string]any) { step(m, 0)["body"] = "{{cred.nope|json}}" },
		"unbekannter Filter":         func(m map[string]any) { step(m, 0)["body"] = "{{cred.user|shell}}" },
		"raw im Body":                func(m map[string]any) { step(m, 0)["body"] = "{{cred.user|raw}}" },
		"placeholder without filter": func(m map[string]any) { step(m, 0)["body"] = "{{cred.user}}" },
		"key without permission":     func(m map[string]any) { step(m, 1)["body"] = "{{cert.key|json}}" },
		"var before extraction":      func(m map[string]any) { step(m, 0)["body"] = "{{var.token|json}}" },
		"verbotener Header":          func(m map[string]any) { step(m, 1)["headers"] = map[string]any{"Host": "x"} },
		"unbekannte Aktion":          func(m map[string]any) { m["actions"].(map[string]any)["present"] = []any{} },
		"wrong method":               func(m map[string]any) { step(m, 0)["method"] = "CONNECT" },
		"http-base_url":              func(m map[string]any) { m["base_url"] = "http://x.example"; m["config_fields"] = []any{} },
		"invalid id":                 func(m map[string]any) { m["id"] = "Bad_ID" },
		"rec in target":              func(m map[string]any) { step(m, 0)["body"] = "{{rec.value|json}}" },
		"pem for a field value":      func(m map[string]any) { step(m, 0)["body"] = "{{cred.user|pem}}" },
		"pem for cert.name":          func(m map[string]any) { step(m, 1)["body"] = "{{cert.name|pem}}" },
		"pem im Header":              func(m map[string]any) { step(m, 1)["headers"] = map[string]any{"X-C": "{{cert.pem|pem}}"} },
		"geheimes Konfigurationsfeld": func(m map[string]any) {
			m["config_fields"].([]any)[0].(map[string]any)["secret"] = true
		},
		"too many steps": func(m map[string]any) {
			s := deploySteps(m)
			for len(s) <= maxSteps {
				s = append(s, s[0])
			}
			m["actions"].(map[string]any)["deploy"] = s
		},
	}
	for name, f := range cases {
		if _, err := Parse(mutate(t, f)); err == nil {
			t.Errorf("%s: not rejected", name)
		}
	}
}

func TestRunTarget(t *testing.T) {
	netguard.AllowLoopbackForTesting(t)
	var gotAuth, gotPath, gotPEM string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login":
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in["password"] != "s3cret-pass" {
				w.WriteHeader(401)
				_, _ = io.WriteString(w, "bad password s3cret-pass")
				return
			}
			_, _ = io.WriteString(w, `{"data":{"token":"tok-12345"}}`)
		case "/redirect":
			http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
		default:
			gotAuth, gotPath = r.Header.Get("Authorization"), r.URL.EscapedPath()
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			gotPEM = in["pem"]
			w.WriteHeader(201)
		}
	}))
	defer srv.Close()
	m, err := Parse([]byte(targetManifest))
	if err != nil {
		t.Fatal(err)
	}
	vars := func(pw string) Vars {
		return Vars{
			"cfg":  {"base_url": srv.URL, "insecure_skip_tls": "true"},
			"cred": {"user": "admin", "password": pw},
			"cert": {"name": "web/01", "fullchain": "-----BEGIN CERTIFICATE-----\n"},
		}
	}
	if _, err := m.Run(context.Background(), "deploy", vars("s3cret-pass")); err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if gotAuth != "Bearer tok-12345" || gotPath != "/api/certs/web%2F01" || !strings.HasPrefix(gotPEM, "-----BEGIN") {
		t.Errorf("request: auth=%q path=%q pem=%q", gotAuth, gotPath, gotPEM)
	}
	_, err = m.Run(context.Background(), "deploy", vars("wrong-pass-123"))
	if err == nil || strings.Contains(err.Error(), "wrong-pass-123") || !strings.Contains(err.Error(), "401") {
		t.Errorf("expected an error without the secret: %v", err)
	}
	// Without a TLS exception the test certificate is rejected.
	v := vars("s3cret-pass")
	v["cfg"]["insecure_skip_tls"] = "false"
	if _, err := m.Run(context.Background(), "deploy", v); err == nil {
		t.Error("unknown certificate accepted")
	}
	// A redirect to a foreign host is not followed.
	rm, err := Parse(mutate(t, func(x map[string]any) {
		x["actions"] = map[string]any{"deploy": []any{map[string]any{"name": "r", "method": "GET", "path": "/redirect"}}}
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rm.Run(context.Background(), "deploy", vars("s3cret-pass")); err == nil || !strings.Contains(err.Error(), "nicht erlaubt") {
		t.Errorf("redirect to a foreign host: %v", err)
	}
	// expect_text: HTTP 200 with an error message in the body (e.g. PAN-OS) counts as an error.
	for text, wantErr := range map[string]bool{`"token"`: false, `status="success"`: true} {
		em, err := Parse(mutate(t, func(x map[string]any) { step(x, 0)["expect_text"] = text }))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := em.Run(context.Background(), "deploy", vars("s3cret-pass")); (err != nil) != wantErr {
			t.Errorf("expect_text %s: error %v", text, err)
		}
	}
}

// The example modules in docs/examples must stay valid (official modules are tested in AutoCert-Modules).
func TestExampleModulesParse(t *testing.T) {
	files, _ := filepath.Glob("../../docs/examples/*/module.json")
	if len(files) < 2 {
		t.Fatalf("only %d example modules found", len(files))
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(raw); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func zipOf(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(data)
	}
	_ = zw.Close()
	return buf.Bytes()
}

func TestReadZipAndSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	manifest := []byte(targetManifest)
	sig := Sign(priv, manifest)
	p, err := ReadZip(zipOf(t, map[string][]byte{"module.json": manifest, "module.json.sig": []byte(sig), "README.md": []byte("# x")}))
	if err != nil || !Verify(hex.EncodeToString(pub), p.Manifest, p.Signature) {
		t.Fatalf("valid package: %v", err)
	}
	if Verify(hex.EncodeToString(pub), append(manifest, ' '), sig) {
		t.Error("modified module.json accepted as validly signed")
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if Verify(hex.EncodeToString(other), manifest, sig) {
		t.Error("foreign key accepted")
	}
	bad := map[string]map[string][]byte{
		"path upwards":     {"../module.json": manifest},
		"Unterordner":      {"x/module.json": manifest},
		"foreign file":     {"module.json": manifest, "run.sh": []byte("x")},
		"without manifest": {"README.md": []byte("x")},
		"Zip-Bombe":        {"module.json": bytes.Repeat([]byte(" "), 3<<20)},
	}
	for name, files := range bad {
		if _, err := ReadZip(zipOf(t, files)); err == nil {
			t.Errorf("%s: not rejected", name)
		}
	}
}

const dnsManifest = `{
  "schema": 1, "kind": "dns", "id": "test.rest-dns", "version": "1.0.0", "name": "REST DNS", "publisher": "Test",
  "fields": [
    {"key": "base_url", "label": {"de": "API"}, "required": true},
    {"key": "insecure_skip_tls", "label": {"de": "TLS"}, "type": "checkbox"},
    {"key": "zone", "label": {"de": "Zone"}, "required": true},
    {"key": "token", "label": {"de": "Token"}, "secret": true, "required": true}
  ],
  "actions": {
    "present": [{"name": "create", "method": "POST", "path": "/zones/{{cred.zone|url}}/records",
      "headers": {"X-Token": "{{cred.token|raw}}"},
      "body": "{\"name\":{{rec.name|json}},\"value\":{{rec.value|json}}}", "extract": {"id": "json:id"}}],
    "cleanup": [{"name": "delete", "method": "DELETE", "path": "/records/{{var.id|url}}", "headers": {"X-Token": "{{cred.token|raw}}"}}]
  }
}`

func TestParseDNS(t *testing.T) {
	if _, err := Parse([]byte(dnsManifest)); err != nil {
		t.Fatalf("DNS manifest rejected: %v", err)
	}
	if _, err := Parse([]byte(strings.Replace(dnsManifest, `{"key": "zone", "label": {"de": "Zone"}, "required": true},`, "", 1))); err == nil {
		t.Error("rec.name without field zone accepted")
	}
}
