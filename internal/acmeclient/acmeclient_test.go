package acmeclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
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
	if chCount < 5 { // the CNAME guides; Swiss API providers are modules
		t.Fatalf("expected at least 5 Swiss (CH) templates, found %d", chCount)
	}

	// Providers moved to modules are no longer built in; without an active module they are rejected.
	for _, code := range []string{"infomaniak", "cloudflare", "netcup", "exoscale", "module:autocert.infomaniak"} {
		if _, err := NewSolver(code, []byte(`{"api_token":"x","zone_name":"example.com"}`)); err == nil {
			t.Fatalf("%s: expected an error without an active module", code)
		}
	}
}

func TestSignedPostRetriesOnBadNonce(t *testing.T) {
	var attempts atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		w.Header().Set("Replay-Nonce", "fresh-nonce")
		if n == 1 {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:badNonce","detail":"stale"}`))
			return
		}
		w.Header().Set("Location", "https://acme.test/acct/123")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"valid"}`))
	}))
	defer ts.Close()

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mgr := &Manager{httpClient: ts.Client()}
	body, loc, nextNonce, err := mgr.signedPost(context.Background(), ts.URL, "stale-nonce", priv, "", map[string]any{"termsOfServiceAgreed": true})
	if err != nil {
		t.Fatalf("expected badNonce retry to succeed, got err=%v", err)
	}
	if attempts.Load() != 2 || loc != "https://acme.test/acct/123" || nextNonce != "fresh-nonce" || len(body) == 0 {
		t.Fatalf("unexpected retry result: attempts=%d loc=%q nonce=%q", attempts.Load(), loc, nextNonce)
	}
}
