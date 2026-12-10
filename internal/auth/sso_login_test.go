package auth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/netguard"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func newSSORepo(t *testing.T, cfg *store.SSOProviderConfig, users ...*store.User) *Manager {
	t.Helper()
	repo, err := store.NewRepository(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	for _, u := range users {
		if err := repo.SaveUser(super, u); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.SaveSSOConfig(super, cfg); err != nil {
		t.Fatal(err)
	}
	return NewManager(make([]byte, 32), repo, nil)
}

// fakeLDAPS answers simple binds: success only if the password "Richtig-1" is in the request.
func fakeLDAPS(t *testing.T) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS() // only for a test certificate
	cert := srv.TLS.Certificates
	srv.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: cert})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				n, _ := c.Read(buf)
				code := byte(49) // invalidCredentials
				if bytes.Contains(buf[:n], []byte("Richtig-1")) {
					code = 0
				}
				_, _ = c.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, code, 0x04, 0x00, 0x04, 0x00})
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestADLogin(t *testing.T) {
	netguard.AllowLoopbackForTesting(t)
	addr := fakeLDAPS(t)
	m := newSSORepo(t,
		&store.SSOProviderConfig{ADEnabled: true, ADLDAPSHostPort: addr, ADDomainSuffix: "firma.local", ADInsecureSkipTLS: true},
		&store.User{Username: "anna@firma.local", AuthSource: "ad_ldaps", TenantRole: "TenantAuditor", TenantID: "t1"},
		&store.User{Username: "lokal", AuthSource: "local", PasswordHash: dummyPasswordHash(), GlobalRole: "GlobalAuditor"},
	)
	ctx := context.Background()
	if _, tok, err := m.AuthenticatePassword(ctx, "anna", "Richtig-1", ""); err != nil || tok == "" {
		t.Fatalf("AD-Login mit Suffix-Ergänzung: %v", err)
	}
	if _, _, err := m.AuthenticatePassword(ctx, "anna@firma.local", "Falsch-1", ""); err == nil {
		t.Fatal("falsches AD-Passwort akzeptiert")
	}
	if _, _, err := m.AuthenticatePassword(ctx, "anna@firma.local", "", ""); err == nil {
		t.Fatal("leeres Passwort (anonymer Bind) akzeptiert")
	}
	if _, _, err := m.AuthenticatePassword(ctx, "fremd@firma.local", "Richtig-1", ""); err == nil {
		t.Fatal("nicht angelegtes AD-Konto akzeptiert")
	}
	// A local account is never checked against AD.
	if _, _, err := m.AuthenticatePassword(ctx, "lokal", "Richtig-1", ""); err == nil {
		t.Fatal("lokales Konto per AD-Passwort angemeldet")
	}
}

type fakeIdP struct {
	srv           *httptest.Server
	key           *rsa.PrivateKey
	tenant, appID string
	claims        func(nonce string) map[string]any // adjustable per test
	signWith      *rsa.PrivateKey
	setNonce      func(string)
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := &fakeIdP{key: key, signWith: key, tenant: "11111111-2222-3333-4444-555555555555", appID: "app-1"}
	var lastNonce string
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/discovery/v2.0/keys"):
			e := big.NewInt(int64(key.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
				"kty": "RSA", "kid": "k1", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(e),
			}}})
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			_ = r.ParseForm()
			if r.Form.Get("code") != "good-code" || r.Form.Get("code_verifier") == "" {
				w.WriteHeader(400)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": f.sign(f.claims(lastNonce))})
		}
	}))
	t.Cleanup(f.srv.Close)
	f.claims = func(nonce string) map[string]any {
		return map[string]any{
			"sub": "sub-max-1", "iss": f.srv.URL + "/" + f.tenant + "/v2.0", "aud": f.appID, "tid": f.tenant, "nonce": nonce,
			"exp": time.Now().Add(time.Hour).Unix(), "nbf": time.Now().Add(-time.Minute).Unix(), "iat": time.Now().Add(-time.Minute).Unix(),
			"preferred_username": "max@firma.ch",
		}
	}
	f.setNonce = func(n string) { lastNonce = n }
	return f
}

func (f *fakeIdP) sign(claims map[string]any) string {
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	p, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	sum := sha256.Sum256([]byte(in))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, f.signWith, crypto.SHA256, sum[:])
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestEntraLogin(t *testing.T) {
	idp := newFakeIdP(t)
	cfg := &store.SSOProviderConfig{EntraEnabled: true, EntraTenantID: idp.tenant, EntraClientID: idp.appID, EntraRedirectURL: "https://ac.test/api/v1/auth/entra/callback"}
	m := newSSORepo(t, cfg,
		&store.User{Username: "max@firma.ch", AuthSource: "entra_oidc", GlobalRole: "GlobalAuditor"},
		&store.User{Username: "lokal@firma.ch", AuthSource: "local", GlobalRole: "GlobalAuditor"},
	)
	m.entra().authority = idp.srv.URL
	m.entra().client = idp.srv.Client()
	ctx := context.Background()

	// login starts a flow and returns state + nonce in the authorize URL.
	start := func() string {
		raw, err := m.EntraLoginURL(cfg)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(raw)
		if u.Query().Get("code_challenge_method") != "S256" {
			t.Fatalf("PKCE fehlt: %s", raw)
		}
		idp.setNonce(u.Query().Get("nonce"))
		return u.Query().Get("state")
	}

	state := start()
	code, user, err := m.EntraCallback(ctx, cfg, state, "good-code")
	if err != nil || user != "max@firma.ch" {
		t.Fatalf("gültiges Token abgelehnt: %v", err)
	}
	if _, tok, err := m.RedeemSSOCode(code); err != nil || tok == "" {
		t.Fatalf("Einmal-Code: %v", err)
	}
	if _, _, err := m.RedeemSSOCode(code); err == nil {
		t.Fatal("Einmal-Code zweimal eingelöst")
	}
	if _, _, err := m.EntraCallback(ctx, cfg, state, "good-code"); err == nil {
		t.Fatal("State wiederverwendet")
	}

	orig := idp.claims
	bad := map[string]func(c map[string]any){
		"falsche Audience": func(c map[string]any) { c["aud"] = "andere-app" },
		"abgelaufen":       func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
		"falscher Nonce":   func(c map[string]any) { c["nonce"] = "x" },
		"fremder Tenant":   func(c map[string]any) { c["tid"] = "99999999-2222-3333-4444-555555555555" },
		"unbekannter User": func(c map[string]any) { c["preferred_username"] = "niemand@firma.ch" },
		"lokales Konto":    func(c map[string]any) { c["preferred_username"] = "lokal@firma.ch" },
		"missing sub":      func(c map[string]any) { delete(c, "sub") },
		"multi aud no azp": func(c map[string]any) { c["aud"] = []string{idp.appID, "other-app"} },
		"multi aud bad azp": func(c map[string]any) {
			c["aud"] = []string{idp.appID, "other-app"}
			c["azp"] = "other-app"
		},
	}
	for name, mutate := range bad {
		idp.claims = func(n string) map[string]any { c := orig(n); mutate(c); return c }
		if _, _, err := m.EntraCallback(ctx, cfg, start(), "good-code"); err == nil {
			t.Errorf("%s: akzeptiert", name)
		}
	}
	idp.claims = orig
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	idp.signWith = other
	if _, _, err := m.EntraCallback(ctx, cfg, start(), "good-code"); err == nil {
		t.Error("falsche Signatur akzeptiert")
	}
	idp.signWith = idp.key
	if _, _, err := m.EntraCallback(ctx, cfg, start(), "bad-code"); err == nil {
		t.Error("abgelehnter Code akzeptiert")
	}
	cfg.EntraTenantID = "common"
	if _, err := m.EntraLoginURL(cfg); err == nil {
		t.Error("Tenant 'common' muss abgelehnt werden")
	}
	cfg.EntraTenantID = idp.tenant

	// Verify immutable Entra oid binding: first login with oid binds user, renamed UPN still matches via oid,
	// while a different oid presenting the old username is rejected (prevents UPN recycling spoof).
	const boundOID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	idp.claims = func(n string) map[string]any {
		c := orig(n)
		c["oid"] = boundOID
		return c
	}
	if code2, user2, err := m.EntraCallback(ctx, cfg, start(), "good-code"); err != nil || user2 != "max@firma.ch" {
		t.Fatalf("oid-bound login failed: %v", err)
	} else if _, _, err := m.RedeemSSOCode(code2); err != nil {
		t.Fatal(err)
	}
	idp.claims = func(n string) map[string]any {
		c := orig(n)
		c["oid"] = boundOID
		c["preferred_username"] = "max.renamed@firma.ch"
		return c
	}
	if code3, user3, err := m.EntraCallback(ctx, cfg, start(), "good-code"); err != nil || user3 != "max@firma.ch" {
		t.Fatalf("login by bound oid after UPN rename failed: user=%q err=%v", user3, err)
	} else if _, _, err := m.RedeemSSOCode(code3); err != nil {
		t.Fatal(err)
	}
	idp.claims = func(n string) map[string]any {
		c := orig(n)
		c["oid"] = "99999999-0000-0000-0000-000000000000"
		return c
	}
	if _, _, err := m.EntraCallback(ctx, cfg, start(), "good-code"); err == nil {
		t.Fatal("UPN recycling spoof with different oid must be rejected")
	}

	// Valid multi-audience with matching azp and uppercase EntraTenantID config
	idp.claims = func(n string) map[string]any {
		c := orig(n)
		c["oid"] = boundOID
		c["aud"] = []string{idp.appID, "other-app"}
		c["azp"] = idp.appID
		return c
	}
	upperCfg := *cfg
	upperCfg.EntraTenantID = strings.ToUpper(cfg.EntraTenantID)
	if code4, _, err := m.EntraCallback(ctx, &upperCfg, start(), "good-code"); err != nil {
		t.Fatalf("multi-aud with valid azp and uppercase tenant config rejected: %v", err)
	} else if _, _, err := m.RedeemSSOCode(code4); err != nil {
		t.Fatal(err)
	}
}
