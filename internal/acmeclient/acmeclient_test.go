package acmeclient

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
)

func TestCNAMEDelegationAndDNS01DigestAndEAB(t *testing.T) {
	rec1 := ResolveChallengeRecordName("*.kunde.ch", "")
	if rec1 != "_acme-challenge.kunde.ch" {
		t.Fatalf("unerwarteter DNS-01 Record: %s", rec1)
	}

	rec2 := ResolveChallengeRecordName("*.example.org", "acme-auth.example.com")
	if rec2 != "_acme-challenge.example.org.acme-auth.example.com" {
		t.Fatalf("unerwarteter CNAME-Alias-Record: %s", rec2)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	txt, keyAuth, err := ComputeDNS01KeyAuthDigest("challenge-token-123", &priv.PublicKey)
	if err != nil || len(txt) != 43 || keyAuth == "" {
		t.Fatalf("ungültiger DNS-01 Digest: txt=%q err=%v", txt, err)
	}

	eab, err := BuildEABJWS("kid-swisssign-1", []byte("0123456789abcdef0123456789abcdef"), &priv.PublicKey, LetsEncryptProductionURL)
	if err != nil || eab["signature"] == "" {
		t.Fatalf("BuildEABJWS fehlgeschlagen: %v", err)
	}
}

func TestSwissProviderTemplatesAndBuiltinSolvers(t *testing.T) {
	chCount := 0
	for _, item := range GetProviderTemplates() {
		if item.Region == "CH" {
			chCount++
		}
	}
	if chCount < 6 {
		t.Fatalf("expected at least 6 Swiss (CH) templates, found %d", chCount)
	}

	if _, err := NewSolver("exoscale", []byte(`{"api_key":"EXO123","api_secret":"sec","domain_id":"uuid-1"}`)); err != nil {
		t.Fatalf("exoscale solver init failed: %v", err)
	}
	// Providers moved to modules are no longer built in; without an active module they are rejected.
	for _, code := range []string{"infomaniak", "cloudflare", "netcup", "module:autocert.infomaniak"} {
		if _, err := NewSolver(code, []byte(`{"api_token":"x","zone_name":"example.com"}`)); err == nil {
			t.Fatalf("%s: expected an error without an active module", code)
		}
	}
}
