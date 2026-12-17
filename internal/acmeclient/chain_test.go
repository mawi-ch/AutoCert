package acmeclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPreferredChainPicksMatchingAlternate(t *testing.T) {
	mk := func(cn string, serial int64, pub, signerKey any, parent *x509.Certificate, ca bool) *x509.Certificate {
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: ca, BasicConstraintsValid: true}
		if parent == nil {
			parent = tpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, signerKey)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	key := func() *ecdsa.PrivateKey { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return k }
	pemOf := func(cs ...*x509.Certificate) []byte {
		var out []byte
		for _, c := range cs {
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		}
		return out
	}
	rootAKey, rootBKey, intKey, leafKey := key(), key(), key(), key()
	rootA := mk("Root A", 1, &rootAKey.PublicKey, rootAKey, nil, true)
	rootB := mk("Root B", 2, &rootBKey.PublicKey, rootBKey, nil, true)
	intA := mk("Issuing CA", 3, &intKey.PublicKey, rootAKey, rootA, true)
	intB := mk("Issuing CA", 4, &intKey.PublicKey, rootBKey, rootB, true) // cross-signed: same key, other root
	leaf := mk("www.example.test", 5, &leafKey.PublicKey, intKey, intA, false)
	otherLeaf := mk("www.example.test", 6, &leafKey.PublicKey, intKey, intB, false)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "n")
		switch r.URL.Path {
		case "/alt/other-leaf":
			_, _ = w.Write(pemOf(otherLeaf, intB))
		case "/alt/b":
			_, _ = w.Write(pemOf(leaf, intB))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	defaultChain := string(pemOf(intA))
	hdr := http.Header{"Replay-Nonce": {"n"}}
	hdr.Add("Link", `<https://elsewhere.test/alt/b>;rel="alternate"`) // other host: ignored
	hdr.Add("Link", `</alt/other-leaf>;rel="alternate", <`+srv.URL+`/directory>;rel="index"`)
	hdr.Add("Link", `<`+srv.URL+`/alt/b>; rel="alternate"`)

	mgr := &Manager{httpClient: srv.Client()}
	if !chainMatches(defaultChain, "root a") || chainMatches(defaultChain, "Root B") {
		t.Fatal("chainMatches must compare the topmost issuer case-insensitively")
	}
	got := mgr.preferredChain(context.Background(), srv.URL+"/cert/1", hdr, leafKey, "kid", leaf, defaultChain, "Root B")
	if got != string(pemOf(intB)) {
		t.Fatalf("expected the Root B chain, got %q", got)
	}
	if got := mgr.preferredChain(context.Background(), srv.URL+"/cert/1", hdr, leafKey, "kid", leaf, defaultChain, "Root C"); got != defaultChain {
		t.Fatal("without a matching alternate the default chain must stay")
	}
}
