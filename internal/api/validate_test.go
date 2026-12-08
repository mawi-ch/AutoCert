package api

import (
	"encoding/json"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestInputValidation(t *testing.T) {
	e := newRBACEnv(t)
	root := func(m map[string]any) map[string]any {
		base := map[string]any{"slug": "val-root", "common_name": "Val Root", "organization": "Val", "key_algorithm": "ECDSA-P256", "root_passphrase": "RootPass#2026-long", "validity_years": 10}
		for k, v := range m {
			base[k] = v
		}
		return base
	}
	issue := func(m map[string]any) map[string]any {
		base := map[string]any{"name": "v", "sub_ca_id": e.subID, "profile": "tls_server", "common_name": "v.test.intern", "key_algorithm": "ECDSA-P256", "validity_days": 30}
		for k, v := range m {
			base[k] = v
		}
		return base
	}
	cases := []struct {
		name, path string
		body       map[string]any
	}{
		{"Slug mit Grossbuchstaben", "/api/v1/pki/root-ca", root(map[string]any{"slug": "Val Root"})},
		{"Slug leer", "/api/v1/pki/root-ca", root(map[string]any{"slug": ""})},
		{"CN leer", "/api/v1/pki/root-ca", root(map[string]any{"common_name": " "})},
		{"Organisation fehlt", "/api/v1/pki/root-ca", root(map[string]any{"organization": ""})},
		{"Land dreistellig", "/api/v1/pki/root-ca", root(map[string]any{"country": "CHE"})},
		{"Algorithmus unbekannt", "/api/v1/pki/root-ca", root(map[string]any{"key_algorithm": "DSA-1024"})},
		{"Laufzeit zu lang", "/api/v1/pki/root-ca", root(map[string]any{"validity_years": 99})},
		{"Sub-CA Laufzeit zu lang", "/api/v1/pki/sub-ca", map[string]any{"slug": "val-sub", "common_name": "Val Sub", "key_algorithm": "ECDSA-P256", "validity_years": 21}},
		{"Sub-CA Namensbeschränkung", "/api/v1/pki/sub-ca", map[string]any{"slug": "val-sub", "common_name": "Val Sub", "key_algorithm": "ECDSA-P256", "permitted_domains": []string{"bad domain"}}},
		{"DNS-SAN ungültig", "/api/v1/certificates/internal", issue(map[string]any{"san_dns": []string{"a..b"}})},
		{"Wildcard in der Mitte", "/api/v1/certificates/internal", issue(map[string]any{"san_dns": []string{"a.*.b"}})},
		{"IP-SAN ungültig", "/api/v1/certificates/internal", issue(map[string]any{"san_ips": []string{"10.0.0.300"}})},
		{"E-Mail-SAN ungültig", "/api/v1/certificates/internal", issue(map[string]any{"san_emails": []string{"Max <max@x.ch>"}})},
		{"Gültigkeit zu lang", "/api/v1/certificates/internal", issue(map[string]any{"validity_days": 900})},
		{"Profil unbekannt", "/api/v1/certificates/internal", issue(map[string]any{"profile": "superuser"})},
	}
	for _, c := range cases {
		if code, body := e.do("pki", "POST", c.path, c.body); code != 400 {
			t.Errorf("%s: erwartet 400, erhalten %d %s", c.name, code, body)
		}
	}
	if code, body := e.do("pki", "POST", "/api/v1/certificates/internal", issue(map[string]any{
		"san_dns": []string{"*.v.test.intern", "v.test.intern"}, "san_ips": []string{"10.0.0.1", "::1"}, "san_emails": []string{"pki@test.intern"},
	})); code != 201 {
		t.Errorf("gültige Eingaben abgelehnt: %d %s", code, body)
	}
	if code, body := e.do("pki", "POST", "/api/v1/pki/root-ca", root(nil)); code != 201 {
		t.Fatalf("gültige Root-CA abgelehnt: %d %s", code, body)
	}
	if code, _ := e.do("pki", "POST", "/api/v1/pki/root-ca", root(nil)); code != 400 {
		t.Errorf("doppelter Slug: erwartet 400, erhalten %d", code)
	}
}

func TestModuleOffNeedsNoValidCerts(t *testing.T) {
	e := newRBACEnv(t)
	put := func(pki bool) (int, string) {
		_, body := e.do("super", "GET", "/api/v1/system/settings", nil)
		var s map[string]any
		if err := json.Unmarshal([]byte(body), &s); err != nil {
			t.Fatal(err)
		}
		for k, v := range map[string]string{"admin_listen_addr": ":8443", "enroll_listen_addr": ":8444", "crl_listen_addr": ":8080", "win_ca_listen_addr": ":8445", "agent_listen_addr": ":8446"} {
			s[k] = v
		}
		s["internal_pki_enabled"] = pki
		return e.do("super", "PUT", "/api/v1/system/settings", s)
	}
	if code, body := put(false); code != 409 {
		t.Fatalf("PKI mit gültigem Zertifikat ausgeschaltet: %d %s", code, body)
	}
	if code, body := e.do("pki", "POST", "/api/v1/certificates/"+e.certID+"/revoke", map[string]any{"reason": 4}); code != 200 {
		t.Fatalf("Sperren: %d %s", code, body)
	}
	if code, body := put(false); code != 200 {
		t.Fatalf("PKI ohne gültige Zertifikate nicht ausschaltbar: %d %s", code, body)
	}
	if code, _ := e.do("pki", "POST", "/api/v1/pki/root-ca", map[string]any{"slug": "x-root"}); code != 503 {
		t.Errorf("ausgeschaltete PKI nimmt Anfragen an: %d", code)
	}
}

func TestDNSZoneServers(t *testing.T) {
	s := store.SystemRuntimeSettings{ACMEDNSResolver: "10.0.0.1", DNSZoneServers: []store.DNSZoneServer{
		{Zone: "corp.local", Server: "10.0.0.53"}, {Zone: "dev.corp.local", Server: "10.0.1.53:5353"}}}
	for name, want := range map[string]string{
		"corp.local": "10.0.0.53", "_acme-challenge.www.corp.local": "10.0.0.53",
		"x.dev.corp.local.": "10.0.1.53:5353", "notcorp.local": "10.0.0.1", "example.ch": "10.0.0.1",
	} {
		if got := s.DNSServerFor(name); got != want {
			t.Errorf("DNSServerFor(%q) = %q, erwartet %q", name, got, want)
		}
	}

	e := newRBACEnv(t)
	put := func(zones any) int {
		_, body := e.do("super", "GET", "/api/v1/system/settings", nil)
		var m map[string]any
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			t.Fatal(err)
		}
		for k, v := range map[string]string{"admin_listen_addr": ":8443", "enroll_listen_addr": ":8444", "crl_listen_addr": ":8080", "win_ca_listen_addr": ":8445", "agent_listen_addr": ":8446"} {
			m[k] = v
		}
		m["dns_zone_servers"] = zones
		code, _ := e.do("super", "PUT", "/api/v1/system/settings", m)
		return code
	}
	if code := put([]map[string]string{{"zone": "corp.local", "server": "dns1.corp.local:53"}}); code != 200 {
		t.Errorf("gültige Zone abgelehnt: %d", code)
	}
	for _, bad := range []map[string]string{{"zone": "corp.local", "server": "10.0.0.1:99999"}, {"zone": "bad zone", "server": "10.0.0.1"}, {"zone": "corp.local", "server": ""}} {
		if code := put([]map[string]string{bad}); code != 400 {
			t.Errorf("%v: erwartet 400, erhalten %d", bad, code)
		}
	}
}
