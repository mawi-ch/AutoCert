package api

import "testing"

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
