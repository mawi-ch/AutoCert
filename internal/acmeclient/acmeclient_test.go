package acmeclient

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
)

func TestCNAMEDelegationAndDNS01DigestAndEAB(t *testing.T) {
	// Standard DNS-01 ohne Alias
	rec1 := ResolveChallengeRecordName("*.kunde.ch", "")
	if rec1 != "_acme-challenge.kunde.ch" {
		t.Fatalf("unerwarteter DNS-01 Record: %s", rec1)
	}

	// DNS-01 mit sicherer CNAME-Delegationszone
	rec2 := ResolveChallengeRecordName("*.kunde.ch", "acme-auth.mawi.ch")
	if rec2 != "_acme-challenge.kunde.ch.acme-auth.mawi.ch" {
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

	eab, err := BuildEABJWS("kid-sectigo-1", []byte("0123456789abcdef0123456789abcdef"), &priv.PublicKey, LetsEncryptProductionURL)
	if err != nil || eab["signature"] == "" {
		t.Fatalf("BuildEABJWS fehlgeschlagen: %v", err)
	}
}
