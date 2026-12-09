package modules

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// recorder is a mock appliance that logs "METHOD path body" per request and answers by path.
type recorder struct {
	mu   sync.Mutex
	log  []string
	reqs []*http.Request
}

func (rc *recorder) server(t *testing.T, answer func(r *http.Request, body string) (int, string)) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		rc.mu.Lock()
		rc.log = append(rc.log, r.Method+" "+r.URL.RequestURI()+" "+string(b))
		rc.reqs = append(rc.reqs, r.Clone(context.Background()))
		rc.mu.Unlock()
		code, out := answer(r, string(b))
		w.WriteHeader(code)
		_, _ = io.WriteString(w, out)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func mustParse(t *testing.T, raw string) *Manifest {
	t.Helper()
	m, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("manifest rejected: %v", err)
	}
	return m
}

// manifest builds a target manifest with base_url/insecure config fields plus the given fields and deploy steps.
func manifest(extraTop, cfgFields, credFields, steps string) string {
	return `{"schema": 1, "kind": "target", "id": "test.ext", "version": "1.0.0", "name": "Ext", "publisher": "Test",` + extraTop + `
  "config_fields": [
    {"key": "base_url", "label": {"en": "Address"}},
    {"key": "insecure_skip_tls", "label": {"en": "Skip TLS"}, "type": "checkbox"}` + cfgFields + `],
  "fields": [` + credFields + `],
  "actions": {"deploy": [` + steps + `]}}`
}

func TestParseExtensionRejects(t *testing.T) {
	const cred = `{"key": "user", "label": {"en": "User"}}, {"key": "pw", "label": {"en": "Password"}, "secret": true}`
	cases := map[string]string{
		"unknown category":            manifest(`"category": "toaster",`, "", cred, `{"name": "a", "method": "GET", "path": "/"}`),
		"dns category on target":      manifest(`"category": "ch_dach",`, "", cred, `{"name": "a", "method": "GET", "path": "/"}`),
		"when on undeclared field":    manifest("", "", cred, `{"name": "a", "method": "GET", "path": "/", "when": "cfg.nope"}`),
		"when on later step":          manifest("", "", cred, `{"name": "a", "method": "GET", "path": "/", "when": "ok:b"}, {"name": "b", "method": "GET", "path": "/"}`),
		"failed without continue":     manifest("", "", cred, `{"name": "a", "method": "GET", "path": "/"}, {"name": "b", "method": "GET", "path": "/", "when": "failed:a"}`),
		"when with unknown kind":      manifest("", "", cred, `{"name": "a", "method": "GET", "path": "/", "continue_on_error": true}, {"name": "b", "method": "GET", "path": "/", "when": "maybe:a"}`),
		"foreach on unknown field":    manifest("", "", cred, `{"name": "a", "method": "GET", "path": "/", "foreach": "cfg.nope"}`),
		"foreach on var":              manifest("", "", cred, `{"name": "a", "method": "GET", "path": "/", "foreach": "var.x"}`),
		"item without foreach":        manifest("", "", cred, `{"name": "a", "method": "POST", "path": "/", "body": "{{item|json}}"}`),
		"item with a name":            manifest("", `, {"key": "l", "label": {"en": "L"}, "type": "textarea"}`, cred, `{"name": "a", "method": "POST", "path": "/", "foreach": "cfg.l", "body": "{{item.x|json}}"}`),
		"placeholder without name":    manifest("", "", cred, `{"name": "a", "method": "POST", "path": "/", "body": "{{cred|json}}"}`),
		"range in body":               manifest("", "", cred, `{"name": "a", "method": "POST", "path": "/", "body": "{{cred.user|range}}"}`),
		"xml in header":               manifest("", "", cred, `{"name": "a", "method": "GET", "path": "/", "headers": {"X-A": "{{cred.user|xml}}"}}`),
		"unknown auth type":           manifest(`"auth": {"type": "kerberos"},`, "", cred, `{"name": "a", "method": "GET", "path": "/"}`),
		"basic without password":      manifest(`"auth": {"type": "basic", "username": "{{cred.user|raw}}"},`, "", cred, `{"name": "a", "method": "GET", "path": "/"}`),
		"auth field of other type":    manifest(`"auth": {"type": "basic", "username": "{{cred.user|raw}}", "password": "{{cred.pw|raw}}", "region": "x"},`, "", cred, `{"name": "a", "method": "GET", "path": "/"}`),
		"auth with var":               manifest(`"auth": {"type": "basic", "username": "{{var.x|raw}}", "password": "{{cred.pw|raw}}"},`, "", cred, `{"name": "a", "method": "GET", "path": "/"}`),
		"auth with json filter":       manifest(`"auth": {"type": "basic", "username": "{{cred.user|json}}", "password": "{{cred.pw|raw}}"},`, "", cred, `{"name": "a", "method": "GET", "path": "/"}`),
		"token host from a field":     manifest(`"auth": {"type": "oauth2_client_credentials", "token_url": "https://{{cred.user|url}}/token", "client_id": "{{cred.user|raw}}", "client_secret": "{{cred.pw|raw}}"},`, "", cred, `{"name": "a", "method": "GET", "path": "/"}`),
		"token url over http":         manifest(`"auth": {"type": "oauth2_client_credentials", "token_url": "http://login.example/token", "client_id": "{{cred.user|raw}}", "client_secret": "{{cred.pw|raw}}"},`, "", cred, `{"name": "a", "method": "GET", "path": "/"}`),
		"token url with userinfo":     manifest(`"auth": {"type": "oauth2_client_credentials", "token_url": "https://a@login.example/token", "client_id": "{{cred.user|raw}}", "client_secret": "{{cred.pw|raw}}"},`, "", cred, `{"name": "a", "method": "GET", "path": "/"}`),
		"extract selector unbalanced": manifest("", "", cred, `{"name": "a", "method": "GET", "path": "/", "extract": {"x": "json:a[k=v.id"}}`),
		"extract selector bad filter": manifest("", "", cred, `{"name": "a", "method": "GET", "path": "/", "extract": {"x": "json:a[k={{cred.user|json}}].id"}}`),
		"extract unknown kind":        manifest("", "", cred, `{"name": "a", "method": "GET", "path": "/", "extract": {"x": "xml:a"}}`),
		"step name with colon":        manifest("", "", cred, `{"name": "a:b", "method": "GET", "path": "/"}`),
	}
	for name, raw := range cases {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s: not rejected", name)
		}
	}
}

// NetScaler style: update, on failure create; FortiGate style: a step per line of a textarea; optional steps.
func TestWhenForeachContinueOnError(t *testing.T) {
	m := mustParse(t, manifest(`"category": "loadbalancer", "vendor": "Example",`,
		`, {"key": "vips", "label": {"en": "VIPs"}, "type": "textarea"}, {"key": "bind_vpn", "label": {"en": "VPN"}, "type": "checkbox"}`,
		`{"key": "user", "label": {"en": "User"}}`,
		`{"name": "update", "method": "PUT", "path": "/certs/{{cert.name|url}}", "body": "{}", "continue_on_error": true},
		 {"name": "create", "method": "POST", "path": "/certs", "body": "{\"n\":{{cert.name|json}}}", "when": "failed:update"},
		 {"name": "after-update", "method": "GET", "path": "/ok", "when": "ok:update"},
		 {"name": "bind", "method": "PUT", "path": "/vip/{{item|url}}?cert={{cert.name|form}}", "body": "{}", "foreach": "cfg.vips"},
		 {"name": "vpn", "method": "PUT", "path": "/vpn", "body": "{}", "when": "cfg.bind_vpn"},
		 {"name": "no-vpn", "method": "GET", "path": "/novpn", "when": "!cfg.bind_vpn"}`))
	var rc recorder
	srv := rc.server(t, func(r *http.Request, _ string) (int, string) {
		if r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/certs/") {
			return 404, "not found"
		}
		return 200, "{}"
	})
	vars := Vars{
		"cfg":  {"base_url": srv.URL, "insecure_skip_tls": "true", "vips": "vip a\n\n  vip-b \n", "bind_vpn": "false"},
		"cred": {"user": "u"},
		"cert": {"name": "web 1"},
	}
	if _, err := m.Run(context.Background(), "deploy", vars); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"PUT /certs/web%201 {}",
		`POST /certs {"n":"web 1"}`,
		"PUT /vip/vip%20a?cert=web+1 {}",
		"PUT /vip/vip-b?cert=web+1 {}",
		"GET /novpn ",
	}
	if strings.Join(rc.log, "|") != strings.Join(want, "|") {
		t.Errorf("requests:\n%q\nwant:\n%q", rc.log, want)
	}
	if _, ok := vars["item"]; ok {
		t.Error("item namespace left behind")
	}
	// Too many foreach lines are an error, not a silent truncation.
	vars["cfg"]["vips"] = strings.Repeat("x\n", maxForeach+1)
	if _, err := m.Run(context.Background(), "deploy", vars); err == nil {
		t.Error("more than maxForeach lines accepted")
	}
	steps := m.Steps()
	if steps[1].When != "failed:update" || !steps[0].ContinueOnError || steps[3].Foreach != "cfg.vips" || !strings.Contains(strings.Join(steps[3].Uses, ","), "item") {
		t.Errorf("review view incomplete: %+v", steps)
	}
}

func TestFiltersAndBasicAuth(t *testing.T) {
	m := mustParse(t, manifest(`"auth": {"type": "basic", "username": "{{cred.user|raw}}", "password": "{{cred.pw|raw}}"},`, "",
		`{"key": "user", "label": {"en": "User"}}, {"key": "pw", "label": {"en": "Password"}, "secret": true}`,
		`{"name": "xml", "method": "POST", "path": "/x", "body": "<n>{{cert.name|xml}}</n>"},
		 {"name": "parts", "method": "POST", "path": "/p", "body": "{\"name\":\"{{cert.cn|jsonpart}}.\",\"form\":\"{{cert.name|form}}\"}"},
		 {"name": "upload", "method": "POST", "path": "/u", "headers": {"Content-Range": "{{cert.fullchain|range}}"}, "body": "{{cert.fullchain|pem}}"},
		 {"name": "anon", "method": "GET", "path": "/anon", "auth": {"type": "none"}}`))
	var rc recorder
	srv := rc.server(t, func(*http.Request, string) (int, string) { return 200, "" })
	vars := Vars{
		"cfg":  {"base_url": srv.URL, "insecure_skip_tls": "true"},
		"cred": {"user": "admin", "pw": "p@ss:w"},
		"cert": {"name": `a&b<"c">`, "cn": `x"y`, "fullchain": "PEMDATA"},
	}
	if _, err := m.Run(context.Background(), "deploy", vars); err != nil {
		t.Fatal(err)
	}
	if got := rc.log[0]; got != "POST /x <n>a&amp;b&lt;&#34;c&#34;&gt;</n>" {
		t.Errorf("xml: %q", got)
	}
	if got := rc.log[1]; got != `POST /p {"name":"x\"y.","form":"a%26b%3C%22c%22%3E"}` {
		t.Errorf("jsonpart/form: %q", got)
	}
	if got := rc.reqs[2].Header.Get("Content-Range"); got != "0-6/7" {
		t.Errorf("range: %q", got)
	}
	for i, r := range rc.reqs {
		u, p, ok := r.BasicAuth()
		if want := i < 3; ok != want || (ok && (u != "admin" || p != "p@ss:w")) {
			t.Errorf("request %d: basic auth %v %q %q", i, ok, u, p)
		}
	}
}

// AWS SigV4 test suite, case get-vanilla.
func TestSigV4Vector(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://example.amazonaws.com/", nil)
	signV4(req, nil, "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "", "us-east-1", "service",
		time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := req.Header.Get("Authorization"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestSigV4Step(t *testing.T) {
	m := mustParse(t, manifest(`"auth": {"type": "aws_sigv4", "access_key": "{{cred.ak|raw}}", "secret_key": "{{cred.sk|raw}}", "region": "us-east-1", "service": "route53"},`, "",
		`{"key": "ak", "label": {"en": "Key"}}, {"key": "sk", "label": {"en": "Secret"}, "secret": true}`,
		`{"name": "change", "method": "POST", "path": "/2013-04-01/hostedzone/Z1/rrset", "headers": {"Content-Type": "text/xml"}, "body": "<x/>"}`))
	var rc recorder
	srv := rc.server(t, func(*http.Request, string) (int, string) { return 200, "" })
	_, err := m.Run(context.Background(), "deploy", Vars{"cfg": {"base_url": srv.URL, "insecure_skip_tls": "true"}, "cred": {"ak": "AKID", "sk": "secret"}})
	if err != nil {
		t.Fatal(err)
	}
	auth := rc.reqs[0].Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKID/") || !strings.Contains(auth, "/us-east-1/route53/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=") || rc.reqs[0].Header.Get("X-Amz-Date") == "" {
		t.Errorf("Authorization: %q", auth)
	}
}

func TestOAuth2ClientCredentials(t *testing.T) {
	var tokenCalls int
	tokenSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenCalls++
		_ = r.ParseForm()
		if r.URL.Path != "/tenant%201/oauth2/v2.0/token" && r.URL.EscapedPath() != "/tenant%201/oauth2/v2.0/token" {
			w.WriteHeader(404)
			return
		}
		if r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("client_secret") != "cs-secret" || r.PostForm.Get("scope") != "https://vault.example/.default" {
			w.WriteHeader(401)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "at-" + r.PostForm.Get("client_id")})
	}))
	defer tokenSrv.Close()
	orig := tokenTransport
	tokenTransport = func() http.RoundTripper { return tokenSrv.Client().Transport }
	defer func() { tokenTransport = orig }()

	host := strings.TrimPrefix(tokenSrv.URL, "https://")
	m := mustParse(t, manifest(`"auth": {"type": "oauth2_client_credentials", "token_url": "https://`+host+`/{{cred.tenant|url}}/oauth2/v2.0/token",
		"client_id": "{{cred.cid|raw}}", "client_secret": "{{cred.cs|raw}}", "scope": "https://vault.example/.default"},`, "",
		`{"key": "tenant", "label": {"en": "Tenant"}}, {"key": "cid", "label": {"en": "Client"}}, {"key": "cs", "label": {"en": "Secret"}, "secret": true}`,
		`{"name": "one", "method": "GET", "path": "/a"}, {"name": "two", "method": "GET", "path": "/b"}`))
	if s := m.Steps()[0]; s.Auth != "oauth2_client_credentials" || s.AuthHost != host {
		t.Errorf("review must show the token host: %+v", s)
	}
	var rc recorder
	srv := rc.server(t, func(r *http.Request, _ string) (int, string) {
		if r.Header.Get("Authorization") != "Bearer at-app1" {
			return 401, "token at-app1 expected"
		}
		return 200, ""
	})
	vars := func(cs string) Vars {
		return Vars{"cfg": {"base_url": srv.URL, "insecure_skip_tls": "true"}, "cred": {"tenant": "tenant 1", "cid": "app1", "cs": cs}}
	}
	if _, err := m.Run(context.Background(), "deploy", vars("cs-secret")); err != nil {
		t.Fatal(err)
	}
	if tokenCalls != 1 || len(rc.log) != 2 {
		t.Errorf("token calls %d, requests %d", tokenCalls, len(rc.log))
	}
	if _, err := m.Run(context.Background(), "deploy", vars("wrong-secret")); err == nil || strings.Contains(err.Error(), "wrong-secret") {
		t.Errorf("token failure must be reported without the secret: %v", err)
	}
}

func TestExtractSelectorAndWholeDocument(t *testing.T) {
	m := mustParse(t, `{"schema": 1, "kind": "dns", "id": "test.sel", "version": "1.0.0", "name": "Sel", "publisher": "Test", "category": "ch_dach",
	  "base_url": "https://api.example",
	  "fields": [{"key": "zone", "label": {"en": "Zone"}}],
	  "actions": {
	    "present": [
	      {"name": "session", "method": "POST", "path": "/session", "body": "{}", "extract": {"session": "json:"}},
	      {"name": "find", "method": "GET", "path": "/records", "extract": {"id": "json:data.records[hostname={{rec.name|raw}}].id", "first": "json:data.records.0.hostname"}}
	    ],
	    "cleanup": [{"name": "delete", "method": "DELETE", "path": "/records/{{var.id|url}}", "headers": {"X-Session": "{{var.session|raw}}"}}]
	  }}`)
	var rc recorder
	srv := rc.server(t, func(r *http.Request, _ string) (int, string) {
		if r.URL.Path == "/session" {
			return 200, `"sess-123"`
		}
		return 200, `{"data":{"records":[{"hostname":"www","id":1},{"hostname":"_acme-challenge.www","id":42}]}}`
	})
	m.BaseURL = srv.URL // test server instead of the fixed host
	vars := Vars{"cfg": {"insecure_skip_tls": "true"}, "cred": {"zone": "example.ch", "insecure_skip_tls": "true"}, "rec": {"name": "_acme-challenge.www"}}
	got, err := m.Run(context.Background(), "present", vars)
	if err != nil {
		t.Fatal(err)
	}
	if got["session"] != "sess-123" || got["id"] != "42" || got["first"] != "www" {
		t.Errorf("extracted: %v", got)
	}
	vars["rec"]["name"] = "_acme-challenge.missing"
	if _, err := m.Run(context.Background(), "present", vars); err == nil {
		t.Error("selector without a match must fail")
	}
}
