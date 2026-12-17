package acmeserver

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/acmeclient"
	"github.com/mawi-ch/AutoCert/internal/audit"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

var b64 = base64.RawURLEncoding

type testClient struct {
	t    *testing.T
	ts   *httptest.Server
	dir  string // z. B. ts.URL+"/acme/alpha-subca"
	key  *ecdsa.PrivateKey
	kid  string
	last string // type of the last error
}

func newClient(t *testing.T, ts *httptest.Server, slug string) *testClient {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &testClient{t: t, ts: ts, dir: ts.URL + "/acme/" + slug, key: k}
}

func (c *testClient) jwk() map[string]string {
	raw, _ := c.key.PublicKey.Bytes() // 0x04 || X || Y
	return map[string]string{"crv": "P-256", "kty": "EC", "x": b64.EncodeToString(raw[1:33]), "y": b64.EncodeToString(raw[33:])}
}

func (c *testClient) nonce() string {
	resp, err := http.Head(c.dir + "/new-nonce")
	if err != nil {
		c.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.Header.Get("Replay-Nonce")
}

// signed builds a JWS; nonce="" fetches a fresh one.
func (c *testClient) signed(url string, payload any, nonce string) []byte {
	if nonce == "" {
		nonce = c.nonce()
	}
	h := map[string]any{"alg": "ES256", "nonce": nonce, "url": url}
	if c.kid == "" {
		h["jwk"] = c.jwk()
	} else {
		h["kid"] = c.kid
	}
	hb, _ := json.Marshal(h)
	pl := ""
	if payload != nil {
		pb, _ := json.Marshal(payload)
		pl = b64.EncodeToString(pb)
	}
	prot := b64.EncodeToString(hb)
	d := sha256.Sum256([]byte(prot + "." + pl))
	r, s, _ := ecdsa.Sign(rand.Reader, c.key, d[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	body, _ := json.Marshal(map[string]string{"protected": prot, "payload": pl, "signature": b64.EncodeToString(sig)})
	return body
}

func (c *testClient) send(url string, body []byte) (int, http.Header, []byte) {
	resp, err := http.Post(url, "application/jose+json", bytes.NewReader(body))
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	var prob struct{ Type string }
	_ = json.Unmarshal(out, &prob)
	c.last = strings.TrimPrefix(prob.Type, "urn:ietf:params:acme:error:")
	return resp.StatusCode, resp.Header, out
}

func (c *testClient) post(url string, payload any) (int, map[string]any) {
	code, _, out := c.send(url, c.signed(url, payload, ""))
	var m map[string]any
	_ = json.Unmarshal(out, &m)
	return code, m
}

func (c *testClient) eab(kid, hmacB64 string) map[string]string {
	key, _ := b64.DecodeString(hmacB64)
	prot := b64.EncodeToString([]byte(`{"alg":"HS256","kid":"` + kid + `","url":"` + c.dir + `/new-account"}`))
	jb, _ := json.Marshal(c.jwk())
	pl := b64.EncodeToString(jb)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(prot + "." + pl))
	return map[string]string{"protected": prot, "payload": pl, "signature": b64.EncodeToString(m.Sum(nil))}
}

func (c *testClient) register(eab map[string]string) int {
	payload := map[string]any{"termsOfServiceAgreed": true}
	if eab != nil {
		payload["externalAccountBinding"] = eab
	}
	url := c.dir + "/new-account"
	code, h, _ := c.send(url, c.signed(url, payload, ""))
	if code == http.StatusCreated || code == http.StatusOK {
		c.kid = h.Get("Location")
	}
	return code
}

func (c *testClient) order(names ...string) (int, map[string]any) {
	ids := make([]map[string]string, 0, len(names))
	for _, n := range names {
		ids = append(ids, map[string]string{"type": "dns", "value": n})
	}
	return c.post(c.dir+"/new-order", map[string]any{"identifiers": ids})
}

func (c *testClient) finalize(order map[string]any, names ...string) (int, map[string]any) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: names[0]}, DNSNames: names}, k)
	return c.post(order["finalize"].(string), map[string]string{"csr": b64.EncodeToString(der)})
}

func TestACMEServerFlows(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	tenant, err := repo.CreateTenant(super, "alpha", "Alpha AG", "pki@alpha.ch")
	if err != nil {
		t.Fatal(err)
	}
	ts0 := store.AccessScope{TenantID: tenant.ID, Actor: "admin"}
	engine := pki.NewEngine(repo, vault, "http://crl.alpha.intern:8080")
	root, err := engine.CreateRootCA(ts0, tenant.ID, "alpha-root", "Alpha Root", "Alpha AG", "ECDSA-P256", "RootOfflinePass#2026!", 10)
	if err != nil {
		t.Fatal(err)
	}
	subA, err := engine.CreateIssuingSubCAFromRoot(ts0, tenant.ID, root.ID, "RootOfflinePass#2026!", "alpha-subca", "Alpha Sub A", "Alpha AG", "ECDSA-P256", 5, []string{"alpha.intern"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.CreateIssuingSubCAFromRoot(ts0, tenant.ID, root.ID, "RootOfflinePass#2026!", "beta-subca", "Alpha Sub B", "Alpha AG", "ECDSA-P256", 5, []string{"alpha.intern"}); err != nil {
		t.Fatal(err)
	}

	s := NewServer("", repo, vault, engine, audit.NewLogger("", "cef"))
	ts := httptest.NewServer(s)
	defer ts.Close()
	s.baseURL = ts.URL
	challenges := map[string]string{} // token → response of the simulated web server
	s.fetchHTTP01 = func(_ context.Context, _ string, token string) (string, error) { return challenges[token], nil }

	setOpen := func(oa *store.ACMEOpenAccess) {
		ca, _ := repo.GetCA(ts0, subA.ID)
		ca.ACMEOpenAccess = oa
		if err := repo.SaveCA(ts0, ca); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("rejected without EAB and without policy", func(t *testing.T) {
		c := newClient(t, ts, "alpha-subca")
		if code := c.register(nil); code != http.StatusUnauthorized || c.last != "externalAccountRequired" {
			t.Fatalf("expected externalAccountRequired, got %d %s", code, c.last)
		}
	})

	t.Run("wrong signature and reused nonce", func(t *testing.T) {
		c := newClient(t, ts, "alpha-subca")
		url := c.dir + "/new-account"
		body := c.signed(url, map[string]any{}, "")
		bad := bytes.Replace(body, []byte(`"signature":"`), []byte(`"signature":"AA`), 1)
		if code, _, _ := c.send(url, bad); code != http.StatusUnauthorized && code != http.StatusBadRequest {
			t.Fatalf("tampered signature accepted: %d", code)
		}
		n := c.nonce()
		c.send(url, c.signed(url, map[string]any{}, n))
		if code, _, _ := c.send(url, c.signed(url, map[string]any{}, n)); code != http.StatusBadRequest || c.last != "badNonce" {
			t.Fatalf("nonce reuse not detected: %d %s", code, c.last)
		}
	})

	tok, hmacKey, err := s.CreateEABProvisionerTokenWithOptions(ts0, tenant.ID, subA.ID, "", "test", []string{"*.alpha.intern"}, nil, true, EABTokenOptions{AllowWildcards: true})
	if err != nil {
		t.Fatal(err)
	}

	var owner *testClient
	var issued map[string]any
	t.Run("EAB: account, order, finalize, download", func(t *testing.T) {
		c := newClient(t, ts, "alpha-subca")
		other := newClient(t, ts, "alpha-subca")
		if code := c.register(other.eab(tok.KID, hmacKey)); code != http.StatusUnauthorized {
			t.Fatalf("EAB with a foreign key accepted: %d", code)
		}
		if code := c.register(c.eab(tok.KID, hmacKey)); code != http.StatusCreated {
			t.Fatalf("registration with EAB: %d %s", code, c.last)
		}
		if code, _ := c.order("evil.example"); code != http.StatusBadRequest {
			t.Fatalf("foreign domain accepted: %d", code)
		}
		code, o := c.order("www.alpha.intern")
		if code != http.StatusCreated || o["status"] != "ready" {
			t.Fatalf("Order: %d %v", code, o)
		}
		if code, _ := c.finalize(o, "www.alpha.intern", "extra.alpha.intern"); code != http.StatusBadRequest {
			t.Fatalf("CSR with extra names accepted: %d", code)
		}
		code, o = c.finalize(o, "www.alpha.intern")
		if code != http.StatusOK || o["status"] != "valid" {
			t.Fatalf("Finalize: %d %v", code, o)
		}
		if code, _, pem := c.send(o["certificate"].(string), c.signed(o["certificate"].(string), nil, "")); code != http.StatusOK || !strings.Contains(string(pem), "BEGIN CERTIFICATE") {
			t.Fatalf("Download: %d", code)
		}
		owner, issued = c, o
	})

	t.Run("ARI: renewalInfo and replaces (RFC 9773)", func(t *testing.T) {
		if owner == nil {
			t.Skip("previous test failed")
		}
		resp, err := ts.Client().Get(owner.dir + "/directory")
		if err != nil {
			t.Fatal(err)
		}
		var dir map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&dir)
		resp.Body.Close()
		ri, _ := dir["renewalInfo"].(string)
		if ri == "" {
			t.Fatal("directory must advertise renewalInfo")
		}
		_, _, pemBytes := owner.send(issued["certificate"].(string), owner.signed(issued["certificate"].(string), nil, ""))
		blk, _ := pem.Decode(pemBytes)
		leaf, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		certID, err := acmeclient.ComputeARICertID(leaf)
		if err != nil {
			t.Fatal(err)
		}
		resp, err = ts.Client().Get(ri + "/" + certID)
		if err != nil {
			t.Fatal(err)
		}
		var info struct {
			SuggestedWindow struct{ Start, End time.Time } `json:"suggestedWindow"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&info)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Retry-After") == "" ||
			!info.SuggestedWindow.Start.After(leaf.NotBefore) || !info.SuggestedWindow.End.Before(leaf.NotAfter) ||
			!info.SuggestedWindow.Start.Before(info.SuggestedWindow.End) {
			t.Fatalf("renewalInfo: %d %+v", resp.StatusCode, info)
		}
		if resp, _ := ts.Client().Get(ri + "/AAAA.AAAA"); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("unknown certificate identifier: %d", resp.StatusCode)
		}

		ids := []map[string]string{{"type": "dns", "value": "www.alpha.intern"}}
		code, o := owner.post(owner.dir+"/new-order", map[string]any{"identifiers": ids, "replaces": certID})
		if code != http.StatusCreated {
			t.Fatalf("order with replaces: %d %s", code, owner.last)
		}
		if code, _ := owner.finalize(o, "www.alpha.intern"); code != http.StatusOK {
			t.Fatalf("finalize with replaces: %d %s", code, owner.last)
		}
		old, err := repo.FindCertBySerial(subA.ID, strings.ToUpper(hex.EncodeToString(leaf.SerialNumber.Bytes())))
		if err != nil || old.RenewedByID == "" || old.Status != "renewed" {
			t.Fatalf("replaced certificate not linked: %+v %v", old, err)
		}
		if code, _ := owner.post(owner.dir+"/new-order", map[string]any{"identifiers": ids, "replaces": certID}); code != http.StatusConflict || owner.last != "alreadyReplaced" {
			t.Fatalf("second replacement must fail with alreadyReplaced: %d %s", code, owner.last)
		}
	})

	t.Run("account survives a restart", func(t *testing.T) {
		if owner == nil {
			t.Skip("previous test failed")
		}
		s.mu.Lock()
		s.accounts = map[string]*acmeAccountSession{} // drop the cache like after a restart
		s.mu.Unlock()
		if code, _ := owner.order("www.alpha.intern"); code != http.StatusCreated {
			t.Fatalf("order after restart: %d %s", code, owner.last)
		}
		s.mu.Lock()
		s.accounts = map[string]*acmeAccountSession{}
		s.mu.Unlock()
		kid := owner.kid
		owner.kid = "" // new-account with jwk: the same key must return the stored account
		if code := owner.register(nil); code != http.StatusOK || owner.kid != kid {
			t.Fatalf("existing account not found after restart: %d %s", code, owner.last)
		}
	})

	t.Run("a foreign account sees neither the certificate nor another CA", func(t *testing.T) {
		if owner == nil {
			t.Skip("previous test failed")
		}
		tok2, key2, _ := s.CreateEABProvisionerTokenWithOptions(ts0, tenant.ID, subA.ID, "", "t2", []string{"*.alpha.intern"}, nil, true, EABTokenOptions{AllowWildcards: true})
		c := newClient(t, ts, "alpha-subca")
		if c.register(c.eab(tok2.KID, key2)) != http.StatusCreated {
			t.Fatal("registration")
		}
		u := issued["certificate"].(string)
		if code, _, _ := c.send(u, c.signed(u, nil, "")); code != http.StatusNotFound {
			t.Fatalf("foreign download allowed: %d", code)
		}
		owner.dir = ts.URL + "/acme/beta-subca"
		if code, _ := owner.order("www.alpha.intern"); code != http.StatusUnauthorized {
			t.Fatalf("account of CA A orders at CA B: %d", code)
		}
		owner.dir = ts.URL + "/acme/alpha-subca"
	})

	t.Run("expired token", func(t *testing.T) {
		past := time.Now().Add(-time.Hour)
		tok.ExpiresAt = &past
		if err := repo.SaveEABToken(ts0, tok); err != nil {
			t.Fatal(err)
		}
		c := newClient(t, ts, "alpha-subca")
		if code := c.register(c.eab(tok.KID, hmacKey)); code != http.StatusUnauthorized {
			t.Fatalf("expired token accepted: %d", code)
		}
		if owner != nil {
			if code, _ := owner.order("www.alpha.intern"); code != http.StatusUnauthorized {
				t.Fatalf("account with an expired token still orders: %d", code)
			}
		}
	})

	t.Run("without EAB with policy: network, domain, http-01", func(t *testing.T) {
		setOpen(&store.ACMEOpenAccess{AllowedDomains: []string{"*.alpha.intern"}, AllowedCIDRs: []string{"10.0.0.0/8"}})
		c := newClient(t, ts, "alpha-subca")
		if code := c.register(nil); code != http.StatusForbidden {
			t.Fatalf("source IP outside the CIDR accepted: %d", code)
		}
		setOpen(&store.ACMEOpenAccess{AllowedDomains: []string{"*.alpha.intern"}, AllowedCIDRs: []string{"127.0.0.0/8", "::1/128"}, AllowWildcards: true})
		if code := c.register(nil); code != http.StatusCreated {
			t.Fatalf("registration without EAB: %d %s", code, c.last)
		}
		if code, _ := c.order("evil.example"); code != http.StatusBadRequest {
			t.Fatalf("foreign domain accepted: %d", code)
		}
		// wildcard: dns-01 only; wrong TXT → invalid, correct TXT → valid
		thumbJSON0, _ := json.Marshal(c.jwk())
		_, thumb0, _ := parseJWK(thumbJSON0)
		for _, good := range []bool{false, true} {
			code, wo := c.order("*.alpha.intern")
			if code != http.StatusCreated || wo["status"] != "pending" {
				t.Fatalf("Wildcard-Order: %d %v", code, wo)
			}
			_, waz := c.post(wo["authorizations"].([]any)[0].(string), nil)
			chs := waz["challenges"].([]any)
			wch := chs[0].(map[string]any)
			if len(chs) != 1 || wch["type"] != "dns-01" || waz["wildcard"] != true {
				t.Fatalf("wildcard must offer exactly dns-01: %v", waz)
			}
			sum := sha256.Sum256([]byte(wch["token"].(string) + "." + thumb0))
			txt := base64.RawURLEncoding.EncodeToString(sum[:])
			if !good {
				txt = "falsch"
			}
			s.lookupTXT = func(_ context.Context, name string) ([]string, error) {
				if name != "_acme-challenge.alpha.intern" {
					return nil, fmt.Errorf("unexpected name %s", name)
				}
				return []string{"anderes", txt}, nil
			}
			_, res := c.post(wch["url"].(string), map[string]any{})
			if want := map[bool]string{false: "invalid", true: "valid"}[good]; res["status"] != want {
				t.Fatalf("dns-01 (gut=%v): %v", good, res)
			}
			if good {
				if code, fo := c.finalize(wo, "*.alpha.intern"); code != http.StatusOK || fo["status"] != "valid" {
					t.Fatalf("Finalize Wildcard: %d %v", code, fo)
				}
			}
		}
		code, o := c.order("app.alpha.intern")
		if code != http.StatusCreated || o["status"] != "pending" {
			t.Fatalf("Order: %d %v", code, o)
		}
		if code, _ := c.finalize(o, "app.alpha.intern"); code != http.StatusForbidden {
			t.Fatalf("finalize before challenge allowed: %d", code)
		}
		_, az := c.post(o["authorizations"].([]any)[0].(string), nil)
		if _, hasWildcard := az["wildcard"]; hasWildcard {
			t.Fatalf("RFC 8555 §7.1.4: wildcard field MUST be absent on non-wildcard authz: %v", az)
		}
		ch := az["challenges"].([]any)[0].(map[string]any)
		// POST-as-GET on challenge URL must NOT trigger validation or mark authz invalid!
		if code, getCh := c.post(ch["url"].(string), nil); code != http.StatusOK || getCh["status"] != "pending" {
			t.Fatalf("POST-as-GET on pending challenge should stay pending, got %d %v", code, getCh)
		}
		thumbJSON, _ := json.Marshal(c.jwk())
		_, thumb, _ := parseJWK(thumbJSON)
		challenges[ch["token"].(string)] = ch["token"].(string) + "." + thumb
		if code, res := c.post(ch["url"].(string), map[string]any{}); code != http.StatusOK || res["status"] != "valid" || res["validated"] == nil {
			t.Fatalf("Challenge: %d %v", code, res)
		}
		// /acct/<id>/orders must return an orders array
		if code, ords := c.post(c.kid+"/orders", nil); code != http.StatusOK || ords["orders"] == nil {
			t.Fatalf("expected /acct/{id}/orders list, got %d %v", code, ords)
		}
		if code, res := c.finalize(o, "app.alpha.intern"); code != http.StatusOK || res["status"] != "valid" {
			t.Fatalf("finalize after challenge: %d %v", code, res)
		}
		setOpen(nil)
		if code, _ := c.order("app.alpha.intern"); code != http.StatusUnauthorized {
			t.Fatalf("account without EAB still orders after disabling: %d", code)
		}
	})
}

func TestACMEServerRejectsWeakCSRsAndCapsNoncesAndDoubleFinalize(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	tenant, err := repo.CreateTenant(super, "alpha", "Alpha AG", "pki@alpha.ch")
	if err != nil {
		t.Fatal(err)
	}
	ts0 := store.AccessScope{TenantID: tenant.ID, Actor: "admin"}
	engine := pki.NewEngine(repo, vault, "http://crl.alpha.intern:8080")
	root, err := engine.CreateRootCA(ts0, tenant.ID, "alpha-root", "Alpha Root", "Alpha AG", "ECDSA-P256", "RootOfflinePass#2026!", 10)
	if err != nil {
		t.Fatal(err)
	}
	subA, err := engine.CreateIssuingSubCAFromRoot(ts0, tenant.ID, root.ID, "RootOfflinePass#2026!", "alpha-subca", "Alpha Sub A", "Alpha AG", "ECDSA-P256", 5, []string{"alpha.intern"})
	if err != nil {
		t.Fatal(err)
	}
	subA.ACMEOpenAccess = &store.ACMEOpenAccess{AllowedDomains: []string{"*.alpha.intern"}, AllowedCIDRs: []string{"127.0.0.0/8", "::1/128"}}
	if err := repo.SaveCA(ts0, subA); err != nil {
		t.Fatal(err)
	}

	s := NewServer("", repo, vault, engine, audit.NewLogger("", "cef"))
	ts := httptest.NewServer(s)
	defer ts.Close()
	s.baseURL = ts.URL

	c := newClient(t, ts, "alpha-subca")
	if code := c.register(nil); code != http.StatusCreated {
		t.Fatalf("register: %d %s", code, c.last)
	}
	s.lookupTXT = func(_ context.Context, _ string) ([]string, error) { return []string{}, nil }
	s.fetchHTTP01 = func(_ context.Context, _, _ string) (string, error) { return "", nil }

	// Configure HTTP-01 expectation on challenge directly via valid token check
	thumbJSON, _ := json.Marshal(c.jwk())
	_, thumb, _ := parseJWK(thumbJSON)
	code, ord := c.order("weak.alpha.intern")
	if code != http.StatusCreated {
		t.Fatalf("order: %d", code)
	}
	_, az := c.post(ord["authorizations"].([]any)[0].(string), nil)
	ch := az["challenges"].([]any)[0].(map[string]any)
	s.fetchHTTP01 = func(_ context.Context, _, tok string) (string, error) {
		return tok + "." + thumb, nil
	}
	if code, res := c.post(ch["url"].(string), map[string]any{}); code != http.StatusOK || res["status"] != "valid" {
		t.Fatalf("challenge: %d %v", code, res)
	}

	// tls-alpn-01 (RFC 8737): offered next to http-01 and dns-01, validated against the presented certificate.
	_, alpnOrd := c.order("fw.alpha.intern")
	_, alpnAz := c.post(alpnOrd["authorizations"].([]any)[0].(string), nil)
	var alpnCh map[string]any
	for _, x := range alpnAz["challenges"].([]any) {
		if m := x.(map[string]any); m["type"] == "tls-alpn-01" {
			alpnCh = m
		}
	}
	if alpnCh == nil {
		t.Fatalf("tls-alpn-01 not offered: %v", alpnAz["challenges"])
	}
	s.probeTLSALPN01 = func(_ context.Context, domain string) (*x509.Certificate, error) {
		return tlsALPNCert(t, []string{domain}, alpnCh["token"].(string)+"."+thumb, true), nil
	}
	if code, res := c.post(alpnCh["url"].(string), map[string]any{}); code != http.StatusOK || res["status"] != "valid" {
		t.Fatalf("tls-alpn-01 challenge: %d %v", code, res)
	}

	// Weak 1024-bit RSA CSR must be rejected (and order must remain ready, not stuck in "processing")
	weakKey, _ := rsa.GenerateKey(rand.Reader, 1024)
	weakCSR, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "weak.alpha.intern"},
		DNSNames: []string{"weak.alpha.intern"},
	}, weakKey)
	if code, _ := c.post(ord["finalize"].(string), map[string]string{"csr": b64.EncodeToString(weakCSR)}); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for 1024-bit RSA CSR, got %d (%s)", code, c.last)
	}

	// Valid CSR finalizes cleanly, second finalize returns 403 orderNotReady
	if code, fo := c.finalize(ord, "weak.alpha.intern"); code != http.StatusOK || fo["status"] != "valid" {
		t.Fatalf("valid finalize after weak CSR failed: %d %v", code, fo)
	}
	if code, _ := c.finalize(ord, "weak.alpha.intern"); code != http.StatusForbidden {
		t.Fatalf("expected second finalize on valid order to be rejected with 403, got %d", code)
	}

	// Hourly quota: with one slot left, two parallel finalizes must yield exactly one certificate.
	s.mu.Lock()
	for id, h := range s.issuedAt {
		for len(h) < defaultCertsPerHour-1 {
			h = append(h, time.Now())
		}
		s.issuedAt[id] = h
	}
	s.mu.Unlock()
	ready := make([]map[string]any, 0, 2)
	for _, name := range []string{"q1.alpha.intern", "q2.alpha.intern"} {
		_, o := c.order(name)
		_, a := c.post(o["authorizations"].([]any)[0].(string), nil)
		if code, res := c.post(a["challenges"].([]any)[0].(map[string]any)["url"].(string), map[string]any{}); code != http.StatusOK || res["status"] != "valid" {
			t.Fatalf("quota challenge: %d %v", code, res)
		}
		ready = append(ready, o)
	}
	codes := make(chan int, 2)
	for i, o := range ready {
		cc := *c // own copy: post() writes cc.last
		go func() {
			code, _ := cc.finalize(o, []string{"q1.alpha.intern", "q2.alpha.intern"}[i])
			codes <- code
		}()
	}
	if a, b := <-codes, <-codes; a+b != http.StatusOK+http.StatusTooManyRequests {
		t.Fatalf("quota with one free slot: expected one 200 and one 429, got %d and %d", a, b)
	}

	// Nonce cap enforcement
	for i := 0; i < maxACMENonces+50; i++ {
		_ = s.issueNonce()
	}
	s.mu.Lock()
	nLen := len(s.nonces)
	s.mu.Unlock()
	if nLen > maxACMENonces {
		t.Fatalf("nonce map exceeded cap %d: got %d", maxACMENonces, nLen)
	}

	// SSRF / malformed DNS identifiers must be rejected with 400
	for _, badIdent := range []string{"169.254.169.254/latest/meta-data", "http://127.0.0.1:8080", "bad host.alpha.intern"} {
		if code, body := c.order(badIdent); code != http.StatusBadRequest {
			t.Fatalf("expected 400 rejectedIdentifier for %q, got %d (%v)", badIdent, code, body)
		}
	}

	// Wildcard order MUST be rejected when AllowWildcards is false
	subA.ACMEOpenAccess.AllowWildcards = false
	_ = repo.SaveCA(ts0, subA)
	if code, body := c.order("*.alpha.intern"); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wildcard when AllowWildcards=false, got %d (%v)", code, body)
	}

	// BoundAccountThumbprint MUST reject a second key using the same EAB token
	tokBind, keyBind, err := s.CreateEABProvisionerTokenWithOptions(ts0, tenant.ID, subA.ID, "", "single-acct", []string{"*.alpha.intern"}, nil, false, EABTokenOptions{AllowWildcards: false})
	if err != nil {
		t.Fatal(err)
	}
	eabClient1 := newClient(t, ts, "alpha-subca")
	if code := eabClient1.register(eabClient1.eab(tokBind.KID, keyBind)); code != http.StatusCreated {
		t.Fatalf("first EAB register failed: %d", code)
	}
	eabClient2 := newClient(t, ts, "alpha-subca")
	if code := eabClient2.register(eabClient2.eab(tokBind.KID, keyBind)); code != http.StatusUnauthorized {
		t.Fatalf("second key using bound EAB token must be rejected with 401, got %d", code)
	}

	// Revoked EAB token MUST be rejected on challenge/order endpoints (handleResource policy check)
	code2, ord2 := eabClient1.order("host1.alpha.intern")
	if code2 != http.StatusCreated {
		t.Fatalf("eabClient1 order failed: %d", code2)
	}
	_ = repo.RevokeEABToken(ts0, tokBind.ID)
	_, az2 := eabClient1.post(ord2["authorizations"].([]any)[0].(string), nil)
	if az2["type"] == nil {
		t.Fatalf("expected error on authz after EAB revocation, got %v", az2)
	}

	// HTTP-01 redirect outside allowed policy domains must be rejected
	cli := newHTTP01Client([]string{"*.alpha.intern"})
	badReq, _ := http.NewRequest(http.MethodGet, "http://evil.outside.test/.well-known/acme-challenge/tok", nil)
	if err := cli.CheckRedirect(badReq, []*http.Request{badReq}); err == nil {
		t.Fatal("expected http-01 redirect to non-policy host to be rejected")
	}

	// Proxy EAB token with explicit ACMEAccountID override forwards that ID to publicProxyFn
	dp := &store.DNSProvider{ID: store.NewUUID(), TenantID: tenant.ID, Name: "cf", ProviderCode: "cloudflare", ACMEAccountID: "acct-default"}
	if err := repo.SaveDNSProvider(ts0, dp); err != nil {
		t.Fatal(err)
	}
	var gotAccountID string
	s.SetPublicProxyFunc(func(_ context.Context, _ string, _ string, acmeAccountID string, _ *x509.CertificateRequest) (string, error) {
		gotAccountID = acmeAccountID
		// Return dummy cert PEM signed by subA so stripRootCertsFromPEMBundle succeeds
		return subA.CertPEM, nil
	})
	tokOverride, keyOverride, err := s.CreateEABProvisionerTokenWithOptions(ts0, tenant.ID, "", dp.ID, "staging-eab", []string{"app.example.org"}, nil, true, EABTokenOptions{
		AllowWildcards: false,
		ACMEAccountID:  "acct-staging",
	})
	if err != nil {
		t.Fatal(err)
	}
	pxClient := newClient(t, ts, "public/"+dp.ID)
	if code := pxClient.register(pxClient.eab(tokOverride.KID, keyOverride)); code != http.StatusCreated {
		t.Fatalf("proxy EAB register failed: %d %s", code, pxClient.last)
	}
	codeP, ordP := pxClient.order("app.example.org")
	if codeP != http.StatusCreated {
		t.Fatalf("proxy order failed: %d", codeP)
	}
	if codeF, fo := pxClient.finalize(ordP, "app.example.org"); codeF != http.StatusOK || fo["status"] != "valid" {
		t.Fatalf("proxy finalize failed: %d %v", codeF, fo)
	}
	if gotAccountID != "acct-staging" {
		t.Fatalf("expected publicProxyFn to receive acmeAccountID %q, got %q", "acct-staging", gotAccountID)
	}

	// RFC 8555 Directory must advertise revokeCert and keyChange
	dirResp, err := http.Get(ts.URL + "/acme/alpha-subca/directory")
	if err != nil {
		t.Fatal(err)
	}
	defer dirResp.Body.Close()
	var dirJSON map[string]any
	if err := json.NewDecoder(dirResp.Body).Decode(&dirJSON); err != nil {
		t.Fatal(err)
	}
	revokeURL, _ := dirJSON["revokeCert"].(string)
	keyChangeURL, _ := dirJSON["keyChange"].(string)
	if revokeURL == "" || keyChangeURL == "" {
		t.Fatalf("directory missing revokeCert or keyChange: %v", dirJSON)
	}

	// Issue a certificate and revoke it via account kid, verify alreadyRevoked and badRevocationReason
	rcClient := newClient(t, ts, "alpha-subca")
	subA.ACMEOpenAccess = &store.ACMEOpenAccess{AllowedDomains: []string{"*.alpha.intern"}, AllowedCIDRs: []string{"127.0.0.0/8", "::1/128"}, AllowWildcards: true}
	if err := repo.SaveCA(ts0, subA); err != nil {
		t.Fatal(err)
	}
	if code := rcClient.register(nil); code != http.StatusCreated {
		t.Fatalf("rcClient register: %d", code)
	}
	rcOrdCode, rcOrd := rcClient.order("rev.alpha.intern")
	if rcOrdCode != http.StatusCreated {
		t.Fatalf("rcClient order: %d", rcOrdCode)
	}
	_, rcAz := rcClient.post(rcOrd["authorizations"].([]any)[0].(string), nil)
	rcCh := rcAz["challenges"].([]any)[0].(map[string]any)
	rcThumbJSON, _ := json.Marshal(rcClient.jwk())
	_, rcThumb, _ := parseJWK(rcThumbJSON)
	s.fetchHTTP01 = func(_ context.Context, _, tokStr string) (string, error) {
		return tokStr + "." + rcThumb, nil
	}
	rcClient.post(rcCh["url"].(string), map[string]any{})
	rcFinCode, rcFin := rcClient.finalize(rcOrd, "rev.alpha.intern")
	if rcFinCode != http.StatusOK || rcFin["status"] != "valid" {
		t.Fatalf("rcClient finalize failed: %d %v", rcFinCode, rcFin)
	}
	certURL := rcFin["certificate"].(string)
	certRespCode, _, certBody := rcClient.send(certURL, rcClient.signed(certURL, nil, ""))
	if certRespCode != http.StatusOK {
		t.Fatalf("download cert failed: %d", certRespCode)
	}
	blk, _ := pem.Decode(certBody)
	if blk == nil {
		t.Fatal("failed to decode PEM cert from order")
	}
	certB64 := b64.EncodeToString(blk.Bytes)

	if badCode, _ := rcClient.post(revokeURL, map[string]any{"certificate": certB64, "reason": 7}); badCode != http.StatusBadRequest {
		t.Fatalf("expected 400 badRevocationReason for reason=7, got %d", badCode)
	}
	revokedCallbackCalled := false
	s.SetOnRevokeFunc(func(_ context.Context, caID string) {
		if caID == subA.ID {
			revokedCallbackCalled = true
		}
	})
	if revCode, revBody := rcClient.post(revokeURL, map[string]any{"certificate": certB64, "reason": 1}); revCode != http.StatusOK {
		t.Fatalf("revokeCert via kid failed: %d %v", revCode, revBody)
	}
	if !revokedCallbackCalled {
		t.Fatal("expected onRevokeFn callback to run")
	}
	if dupCode, _ := rcClient.post(revokeURL, map[string]any{"certificate": certB64, "reason": 1}); dupCode != http.StatusBadRequest || rcClient.last != "alreadyRevoked" {
		t.Fatalf("expected 400 alreadyRevoked, got %d (%s)", dupCode, rcClient.last)
	}

	// Revoke via certificate key (jwk) on a freshly issued cert
	leafKey2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr2DER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "keyrev.alpha.intern"},
		DNSNames: []string{"keyrev.alpha.intern"},
	}, leafKey2)
	_, ordK := rcClient.order("keyrev.alpha.intern")
	_, azK := rcClient.post(ordK["authorizations"].([]any)[0].(string), nil)
	chK := azK["challenges"].([]any)[0].(map[string]any)
	rcClient.post(chK["url"].(string), map[string]any{})
	_, finK := rcClient.post(ordK["finalize"].(string), map[string]any{"csr": b64.EncodeToString(csr2DER)})
	cert2URL := finK["certificate"].(string)
	_, _, cert2PEM := rcClient.send(cert2URL, rcClient.signed(cert2URL, nil, ""))
	blk2, _ := pem.Decode(cert2PEM)
	cert2B64 := b64.EncodeToString(blk2.Bytes)
	certKeyClient := &testClient{t: t, ts: ts, dir: rcClient.dir, key: leafKey2}
	if cCode, cBody := certKeyClient.post(revokeURL, map[string]any{"certificate": cert2B64, "reason": 4}); cCode != http.StatusOK {
		t.Fatalf("revokeCert via cert JWK failed: %d %v", cCode, cBody)
	}

	// RFC 8555 §7.3.5 keyChange: roll rcClient's key over to a brand new ECDSA key
	newAcctKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	newJWK := (&testClient{key: newAcctKey}).jwk()
	oldJWK := rcClient.jwk()
	innerProt, _ := json.Marshal(map[string]any{"alg": "ES256", "url": keyChangeURL, "jwk": newJWK})
	innerPay, _ := json.Marshal(map[string]any{"account": rcClient.kid, "oldKey": oldJWK})
	innerProtB := b64.EncodeToString(innerProt)
	innerPayB := b64.EncodeToString(innerPay)
	inDigest := sha256.Sum256([]byte(innerProtB + "." + innerPayB))
	rI, sI, _ := ecdsa.Sign(rand.Reader, newAcctKey, inDigest[:])
	inSig := make([]byte, 64)
	rI.FillBytes(inSig[:32])
	sI.FillBytes(inSig[32:])
	innerJWS := map[string]string{
		"protected": innerProtB,
		"payload":   innerPayB,
		"signature": b64.EncodeToString(inSig),
	}
	if kcCode, kcBody := rcClient.post(keyChangeURL, innerJWS); kcCode != http.StatusOK {
		t.Fatalf("keyChange failed: %d %v", kcCode, kcBody)
	}
	if oldOrdCode, _ := rcClient.order("after.alpha.intern"); oldOrdCode != http.StatusUnauthorized {
		t.Fatalf("expected old key to return 401 after keyChange, got %d", oldOrdCode)
	}
	rcClient.key = newAcctKey
	if newOrdCode, _ := rcClient.order("after.alpha.intern"); newOrdCode != http.StatusCreated {
		t.Fatalf("expected new key to succeed after keyChange, got %d", newOrdCode)
	}
}
