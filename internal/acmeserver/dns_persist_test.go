package acmeserver

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/audit"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/dnspersist"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestDNSPersist01(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	tenant, _ := repo.CreateTenant(store.AccessScope{IsSuperAdmin: true, Actor: "test"}, "alpha", "Alpha AG", "pki@alpha.ch")
	ts0 := store.AccessScope{TenantID: tenant.ID, Actor: "admin"}
	engine := pki.NewEngine(repo, vault, "http://crl.alpha.intern:8080")
	root, _ := engine.CreateRootCA(ts0, tenant.ID, "alpha-root", "Alpha Root", "Alpha AG", "ECDSA-P256", "RootOfflinePass#2026!", 10)
	sub, err := engine.CreateIssuingSubCAFromRoot(ts0, tenant.ID, root.ID, "RootOfflinePass#2026!", "alpha-subca", "Alpha Sub A", "Alpha AG", "ECDSA-P256", 5, []string{"alpha.intern"})
	if err != nil {
		t.Fatal(err)
	}
	sub.ACMEOpenAccess = &store.ACMEOpenAccess{AllowedDomains: []string{"*.alpha.intern"}, AllowedCIDRs: []string{"127.0.0.0/8", "::1/128"}, AllowWildcards: true}
	_ = repo.SaveCA(ts0, sub)

	s := NewServer("", repo, vault, engine, audit.NewLogger("", "cef"))
	ts := httptest.NewServer(s)
	defer ts.Close()
	// The issuer name must be a domain: serve as acme.alpha.test and route every connection to the test server.
	_, port, _ := net.SplitHostPort(ts.Listener.Addr().String())
	s.baseURL = "http://acme.alpha.test:" + port
	prev := http.DefaultTransport
	http.DefaultTransport = &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, ts.Listener.Addr().String())
	}}
	t.Cleanup(func() { http.DefaultTransport = prev })

	c := newClient(t, ts, "alpha-subca")
	c.dir = s.baseURL + "/acme/alpha-subca"
	resp, err := http.Get(c.dir + "/directory")
	if err != nil {
		t.Fatal(err)
	}
	var dir struct {
		Meta struct {
			IssuerDomainNames []string `json:"issuerDomainNames"`
			AccountHashPrefix string   `json:"accountHashPrefix"`
		} `json:"meta"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&dir)
	resp.Body.Close()
	if len(dir.Meta.IssuerDomainNames) != 1 || dir.Meta.IssuerDomainNames[0] != "acme.alpha.test" || dir.Meta.AccountHashPrefix != c.dir+"/account-hash/" {
		t.Fatalf("directory meta: %+v", dir.Meta)
	}
	if code := c.register(nil); code != http.StatusCreated {
		t.Fatalf("register: %d %s", code, c.last)
	}
	jwk, _ := json.Marshal(c.jwk())
	_, thumb, _ := parseJWK(jwk)

	var records []string
	var asked string
	s.lookupTXT = func(_ context.Context, name string) ([]string, error) { asked = name; return records, nil }
	persistChallenge := func(name string) map[string]any {
		code, o := c.order(name)
		if code != http.StatusCreated {
			t.Fatalf("order %s: %d %s", name, code, c.last)
		}
		_, az := c.post(o["authorizations"].([]any)[0].(string), nil)
		for _, ch := range az["challenges"].([]any) {
			if m := ch.(map[string]any); m["type"] == "dns-persist-01" {
				if _, hasToken := m["token"]; hasToken || fmt.Sprint(m["issuerDomainNames"]) != "[acme.alpha.test]" {
					t.Fatalf("challenge object: %v", m)
				}
				return m
			}
		}
		t.Fatalf("no dns-persist-01 for %s: %v", name, az)
		return nil
	}
	uri := func(domain string) string {
		return dnspersist.AccountURI(dir.Meta.AccountHashPrefix, domain, thumb, c.kid)
	}

	// Wildcard without policy=wildcard is not enough; with it the authorization becomes valid.
	records = []string{dnspersist.Value("acme.alpha.test", uri("alpha.intern"), false)}
	if _, res := c.post(persistChallenge("*.alpha.intern")["url"].(string), map[string]any{}); res["status"] != "invalid" || asked != "_validation-persist.alpha.intern" {
		t.Fatalf("wildcard without policy: %v (asked %s)", res, asked)
	}
	records = []string{"other.ca; accounturi=x", dnspersist.Value("acme.alpha.test", uri("*"), true)}
	if _, res := c.post(persistChallenge("*.alpha.intern")["url"].(string), map[string]any{}); res["status"] != "valid" {
		t.Fatalf("opt-out wildcard record: %v", res)
	}

	// ancestorDomain: only a real parent, then the record of the parent with policy=wildcard counts.
	ch := persistChallenge("www.alpha.intern")
	if code, _ := c.post(ch["url"].(string), map[string]any{"ancestorDomain": "evil.test"}); code != http.StatusBadRequest || c.last != "malformed" {
		t.Fatalf("foreign ancestorDomain: %d %s", code, c.last)
	}
	records = []string{dnspersist.Value("acme.alpha.test", uri("alpha.intern"), true)}
	if _, res := c.post(ch["url"].(string), map[string]any{"ancestorDomain": "alpha.intern"}); res["status"] != "valid" {
		t.Fatalf("ancestorDomain: %v", res)
	}

	// Another account cannot use this account's record.
	other := newClient(t, ts, "alpha-subca")
	other.dir = c.dir
	if other.register(nil) != http.StatusCreated {
		t.Fatal("register second account")
	}
	firstRecord := dnspersist.Value("acme.alpha.test", uri("alpha.intern"), true)
	c = other
	records = []string{firstRecord}
	if _, res := c.post(persistChallenge("app.alpha.intern")["url"].(string), map[string]any{}); res["status"] != "invalid" {
		t.Fatalf("foreign account record accepted: %v", res)
	}
}
