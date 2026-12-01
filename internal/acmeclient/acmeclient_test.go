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

func TestSwissAndDACHProviderTemplatesAndSolvers(t *testing.T) {
	tmpls := GetProviderTemplates()
	chCount := 0
	for _, item := range tmpls {
		if item.Region == "CH" {
			chCount++
		}
	}
	if chCount < 7 {
		t.Fatalf("erwartet mindestens 7 Schweizer (CH) Templates, gefunden: %d", chCount)
	}

	// Infomaniak (CH) Validierung
	if _, err := NewSolver("infomaniak", []byte(`{"api_token":"ik_test","zone_name":"example.com"}`)); err != nil {
		t.Fatalf("Infomaniak Solver Init fehlgeschlagen: %v", err)
	}
	if _, err := NewSolver("infomaniak", []byte(`{"zone_name":"example.com"}`)); err == nil {
		t.Fatal("Infomaniak ohne api_token hätte abgelehnt werden müssen")
	}

	// Exoscale (CH) Validierung
	if _, err := NewSolver("exoscale", []byte(`{"api_key":"EXO123","api_secret":"sec","domain_id":"uuid-1"}`)); err != nil {
		t.Fatalf("Exoscale Solver Init fehlgeschlagen: %v", err)
	}

	// IONOS & Netcup (DACH) Validierung
	if _, err := NewSolver("ionos", []byte(`{"api_key":"pub.sec","zone_id":"z1"}`)); err != nil {
		t.Fatalf("IONOS Solver Init fehlgeschlagen: %v", err)
	}
	if _, err := NewSolver("netcup", []byte(`{"customer_number":"100","api_key":"k","api_password":"p","zone_name":"test.de"}`)); err != nil {
		t.Fatalf("Netcup Solver Init fehlgeschlagen: %v", err)
	}
}
