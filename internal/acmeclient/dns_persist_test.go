package acmeclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/dnspersist"
)

func TestTryDNSPersistDetectsDraftAndUsesPublishedRecord(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	thumb, _ := ComputeECDSAJWKThumbprint(&key.PublicKey)
	const acct = "https://ca.example/acct/7"
	var records []string
	prev := persistTXT
	persistTXT = func(_ context.Context, _ *Manager, name string) ([]string, error) {
		if !strings.HasPrefix(name, "_validation-persist.") || !strings.HasSuffix(name, "example.ch") {
			t.Errorf("unexpected record %s", name)
		}
		return records, nil
	}
	t.Cleanup(func() { persistTXT = prev })
	var hints []string
	ctx := WithProgress(context.Background(), func(code string, args map[string]string) {
		if code == "persist_hint" {
			hints = append(hints, args["value"])
		}
	})
	dir := &acmeDirectory{}
	dir.Meta.AccountHashPrefix = "https://ca.example/account-hash/"
	m := &Manager{}
	draft3 := []acmeChallenge{{Type: "dns-01", URL: "u1"}, {Type: "dns-persist-01", URL: "u2", IssuerDomainNames: []string{"ca.example"}}}
	draft1 := []acmeChallenge{{Type: "dns-persist-01", URL: "u3", IssuerDomainNamesDraft1: []string{"ca.example"}}}

	// Nothing published: dns-01 follows and the record to set is logged, hashed for -03, plain for -01.
	if u, _ := m.tryDNSPersist(ctx, "s", dir, "*.example.ch", true, draft3, &key.PublicKey, acct); u != "" {
		t.Fatal("must fall back without a record")
	}
	want := dnspersist.Value("ca.example", dnspersist.AccountURI(dir.Meta.AccountHashPrefix, "example.ch", thumb, acct), true)
	if len(hints) != 1 || hints[0] != want {
		t.Fatalf("hint %v, want %s", hints, want)
	}
	if u, _ := m.tryDNSPersist(ctx, "s", dir, "www.example.ch", false, draft1, &key.PublicKey, acct); u != "" || hints[1] != "ca.example; accounturi="+acct {
		t.Fatalf("draft -01 hint: %v", hints)
	}

	// Published opt-out record: the persist challenge is used.
	records = []string{dnspersist.Value("ca.example", dnspersist.AccountURI(dir.Meta.AccountHashPrefix, "*", thumb, acct), true)}
	if u, _ := m.tryDNSPersist(ctx, "s", dir, "*.example.ch", true, draft3, &key.PublicKey, acct); u != "u2" {
		t.Fatalf("published record not used: %q", u)
	}

	// A prefix with forbidden characters disables dns-persist-01 (§4.1).
	dir.Meta.AccountHashPrefix = `https://ca.example/"x;`
	if u, _ := m.tryDNSPersist(ctx, "s", dir, "*.example.ch", true, draft3, &key.PublicKey, acct); u != "" || len(hints) != 2 || strings.Contains(strings.Join(hints, ""), `"x`) {
		t.Fatalf("invalid prefix must be ignored: %q %v", u, hints)
	}
}
