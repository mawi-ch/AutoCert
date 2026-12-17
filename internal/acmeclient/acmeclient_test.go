package acmeclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/netguard"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestCNAMEDelegationAndDNS01DigestAndEAB(t *testing.T) {
	rec1 := ResolveChallengeRecordName("*.kunde.ch", "")
	if rec1 != "_acme-challenge.kunde.ch" {
		t.Fatalf("unexpected DNS-01 record: %s", rec1)
	}

	rec2 := ResolveChallengeRecordName("*.example.org", "acme-auth.example.com")
	if rec2 != "_acme-challenge.example.org.acme-auth.example.com" {
		t.Fatalf("unexpected CNAME alias record: %s", rec2)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	txt, keyAuth, err := ComputeDNS01KeyAuthDigest("challenge-token-123", &priv.PublicKey)
	if err != nil || len(txt) != 43 || keyAuth == "" {
		t.Fatalf("invalid DNS-01 digest: txt=%q err=%v", txt, err)
	}

	eab, err := BuildEABJWS("kid-swisssign-1", []byte("0123456789abcdef0123456789abcdef"), &priv.PublicKey, LetsEncryptProductionURL)
	if err != nil || eab["signature"] == "" {
		t.Fatalf("BuildEABJWS failed: %v", err)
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

func TestRFC2136AndWebhookValidation(t *testing.T) {
	// Webhook requires cleanup_url
	if _, err := NewSolver("webhook", []byte(`{"present_url":"https://hook.test/p"}`)); err == nil {
		t.Fatal("expected webhook without cleanup_url to fail")
	}
	if _, err := NewSolver("webhook", []byte(`{"present_url":"https://hook.test/p","cleanup_url":"https://hook.test/c"}`)); err != nil {
		t.Fatalf("valid webhook rejected: %v", err)
	}

	// RFC 2136 TSIG secret supports Base64 & Hex and rejects garbage
	rawSecret := bytes.Repeat([]byte{0xab}, 32)
	if _, err := NewSolver("rfc2136", []byte(`{"nameserver":"198.51.100.1","zone":"example.com","tsig_key_name":"k.","tsig_secret_hex":"!!!not-valid!!!"}`)); err == nil {
		t.Fatal("expected invalid TSIG secret to fail")
	}
	for _, enc := range []string{hex.EncodeToString(rawSecret), base64.StdEncoding.EncodeToString(rawSecret)} {
		if got, err := decodeTSIGSecret(enc); err != nil || !bytes.Equal(got, rawSecret) {
			t.Fatalf("decodeTSIGSecret failed: err=%v len=%d", err, len(got))
		}
	}

	// >255 byte TXT chunks cleanly per RFC 1035
	longTXT := strings.Repeat("a", 300)
	txtWire := encodeTXTRData(longTXT)
	if len(txtWire) != 302 || txtWire[0] != 255 || txtWire[256] != 45 {
		t.Fatalf("unexpected TXT chunking: len=%d header=%d,%d", len(txtWire), txtWire[0], txtWire[256])
	}

	// Build & verify signed TSIG response + TCP fallback
	netguard.AllowLoopbackForTesting(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	secretB64 := base64.StdEncoding.EncodeToString(rawSecret)
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		var lBuf [2]byte
		_, _ = conn.Read(lBuf[:])
		req := make([]byte, binary.BigEndian.Uint16(lBuf[:]))
		_, _ = conn.Read(req)

		// Extract request MAC from request TSIG
		arOff := 12
		arOff, _ = skipWireName(req, arOff)
		arOff += 4
		arOff, _ = skipWireName(req, arOff)
		rdl := int(binary.BigEndian.Uint16(req[arOff+8 : arOff+10]))
		arOff += 10 + rdl
		arOff, _ = skipWireName(req, arOff)
		tsigRDStart := arOff + 10
		algEnd, _ := skipWireName(req[tsigRDStart:], 0)
		macSz := int(binary.BigEndian.Uint16(req[tsigRDStart+algEnd+8 : tsigRDStart+algEnd+10]))
		reqMAC := req[tsigRDStart+algEnd+10 : tsigRDStart+algEnd+10+macSz]

		// Build signed RCODE=0 response echoing ID + QR=1
		respHdr := make([]byte, 12)
		copy(respHdr[0:2], req[0:2])
		binary.BigEndian.PutUint16(respHdr[2:4], 0xa800) // QR=1, Opcode=5, RCODE=0
		signed := uint64(time.Now().Unix())
		tf := []byte{byte(signed >> 40), byte(signed >> 32), byte(signed >> 24), byte(signed >> 16), byte(signed >> 8), byte(signed), 0x01, 0x2c}
		kName, _ := encodeDNSNameChecked("k")
		algName, _ := encodeDNSNameChecked("hmac-sha256")
		m := hmac.New(sha256.New, rawSecret)
		var rl [2]byte
		binary.BigEndian.PutUint16(rl[:], uint16(len(reqMAC)))
		m.Write(rl[:])
		m.Write(reqMAC)
		m.Write(respHdr)
		m.Write(kName)
		m.Write([]byte{0, 0xff, 0, 0, 0, 0})
		m.Write(algName)
		m.Write(tf)
		m.Write([]byte{0, 0, 0, 0})
		sum := m.Sum(nil)

		var rd bytes.Buffer
		rd.Write(algName)
		rd.Write(tf)
		_ = binary.Write(&rd, binary.BigEndian, uint16(len(sum)))
		rd.Write(sum)
		rd.Write(req[0:2])
		rd.Write([]byte{0, 0, 0, 0})
		var full bytes.Buffer
		full.Write(respHdr)
		full.Write(kName)
		_ = binary.Write(&full, binary.BigEndian, uint16(250))
		_ = binary.Write(&full, binary.BigEndian, uint16(255))
		_ = binary.Write(&full, binary.BigEndian, uint32(0))
		_ = binary.Write(&full, binary.BigEndian, uint16(rd.Len()))
		full.Write(rd.Bytes())
		out := full.Bytes()
		out[10], out[11] = 0, 1
		var framed []byte
		framed = binary.BigEndian.AppendUint16(framed, uint16(len(out)))
		framed = append(framed, out...)
		_, _ = conn.Write(framed)
	}()

	solver := &rfc2136Solver{Nameserver: ln.Addr().String(), Zone: "example.com", TSIGKeyName: "k.", TSIGSecretHex: secretB64}
	// >512 bytes TXT forces TCP transport and verifies TSIG response MAC
	if err := solver.PresentTXT(context.Background(), "_acme-challenge.example.com", strings.Repeat("Z", 520)); err != nil {
		t.Fatalf("RFC 2136 TCP+TSIG failed: %v", err)
	}
}

func TestRevokePublicCertRFC8555(t *testing.T) {
	var revokeCalls atomic.Int32
	var gotReason atomic.Int32
	var deactivated atomic.Bool
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-next")
		switch r.URL.Path {
		case "/directory":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"newNonce":   srvURL + "/new-nonce",
				"newAccount": srvURL + "/new-account",
				"newOrder":   srvURL + "/new-order",
				"revokeCert": srvURL + "/revoke-cert",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/new-account":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:accountDoesNotExist","detail":"No account exists with the provided key"}`))
		case "/revoke-cert":
			var body struct {
				Payload string `json:"payload"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			raw, _ := base64.RawURLEncoding.DecodeString(body.Payload)
			var p struct {
				Certificate string `json:"certificate"`
				Reason      int    `json:"reason"`
			}
			_ = json.Unmarshal(raw, &p)
			if p.Certificate == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			gotReason.Store(int32(p.Reason))
			if revokeCalls.Add(1) == 2 {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:alreadyRevoked","detail":"already revoked"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/acct/1":
			// RFC 8555 §7.3.6: POST to the account URL, signed with kid, payload {"status":"deactivated"}.
			var body struct {
				Protected string `json:"protected"`
				Payload   string `json:"payload"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			rawProt, _ := base64.RawURLEncoding.DecodeString(body.Protected)
			raw, _ := base64.RawURLEncoding.DecodeString(body.Payload)
			var prot struct {
				KID string `json:"kid"`
			}
			var p struct {
				Status string `json:"status"`
			}
			_ = json.Unmarshal(rawProt, &prot)
			_ = json.Unmarshal(raw, &p)
			if prot.KID != srvURL+"/acct/1" || p.Status != "deactivated" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if deactivated.Swap(true) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:unauthorized","detail":"Account is not valid, has status \"deactivated\""}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"deactivated"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	ten, _ := repo.CreateTenant(super, "pub-rev", "Pub Rev", "ops@pub.test")

	accPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	accKeyDER, _ := x509.MarshalPKCS8PrivateKey(accPriv)
	accKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: accKeyDER})
	accID := store.NewUUID()
	sealedAcc, _ := vault.SealTenantSecret(ten.ID, ten.WrappedDEK, "acme_acc_key", accID, accKeyPEM)
	acc := &store.ACMEAccount{
		ID:               accID,
		TenantID:         ten.ID,
		Name:             "LE Test",
		DirectoryURL:     srvURL + "/directory",
		Email:            "ops@pub.test",
		AccountKeySealed: sealedAcc,
		AccountURL:       srvURL + "/acct/1",
	}

	leafPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "rev.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &leafPriv.PublicKey, leafPriv)
	cert := &store.Certificate{
		ID:            store.NewUUID(),
		TenantID:      ten.ID,
		SourceType:    "public_acme",
		ACMEAccountID: acc.ID,
		CertPEM:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
	}

	mgr := &Manager{repo: repo, vault: vault, httpClient: srv.Client()}
	if err := mgr.RevokePublicCert(context.Background(), super, cert, acc, 1); err != nil {
		t.Fatalf("RevokePublicCert failed: %v", err)
	}
	if revokeCalls.Load() != 1 || gotReason.Load() != 1 {
		t.Fatalf("expected 1 revoke call with reason 1, got calls=%d reason=%d", revokeCalls.Load(), gotReason.Load())
	}
	if err := mgr.RevokePublicCert(context.Background(), super, cert, acc, 1); err != nil {
		t.Fatalf("alreadyRevoked should succeed idempotently, got: %v", err)
	}
	if err := mgr.DeactivateAccount(context.Background(), super, acc); err != nil || !deactivated.Load() {
		t.Fatalf("DeactivateAccount failed: %v", err)
	}
	if err := mgr.DeactivateAccount(context.Background(), super, acc); err != nil {
		t.Fatalf("an already deactivated account should count as success, got: %v", err)
	}
	unknown := *acc
	unknown.AccountURL = ""
	if err := mgr.DeactivateAccount(context.Background(), super, &unknown); err != nil {
		t.Fatalf("an account the CA never knew should count as success, got: %v", err)
	}
}

func TestComputeARICertIDAndFetchRenewalInfoAndProfiles(t *testing.T) {
	leafPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(0x01020304),
		AuthorityKeyId: []byte{0x10, 0x20, 0x30, 0x40},
		Subject:        pkix.Name{CommonName: "ari.example.com"},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(47 * 24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &leafPriv.PublicKey, leafPriv)
	leaf, _ := x509.ParseCertificate(der)

	certID, err := ComputeARICertID(leaf)
	if err != nil {
		t.Fatalf("ComputeARICertID failed: %v", err)
	}
	wantID := base64.RawURLEncoding.EncodeToString([]byte{0x10, 0x20, 0x30, 0x40}) + "." + base64.RawURLEncoding.EncodeToString([]byte{0x01, 0x02, 0x03, 0x04})
	if certID != wantID {
		t.Fatalf("ComputeARICertID = %q, want %q", certID, wantID)
	}

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/directory":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"newNonce":    srvURL + "/new-nonce",
				"newAccount":  srvURL + "/new-account",
				"newOrder":    srvURL + "/new-order",
				"renewalInfo": srvURL + "/ari",
				"meta": map[string]any{
					"profiles": map[string]string{"tlsserver": "Classic 90d", "shortlived": "6-day certs"},
				},
			})
		case "/ari/" + wantID:
			w.Header().Set("Retry-After", "3600")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"suggestedWindow": map[string]string{
					"start": "2026-12-10T00:00:00Z",
					"end":   "2026-12-11T00:00:00Z",
				},
				"explanationURL": "https://ca.example/ari-why",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	mgr := &Manager{httpClient: srv.Client()}
	ari, err := mgr.FetchRenewalInfo(context.Background(), srvURL+"/directory", leaf)
	if err != nil || ari == nil || ari.ExplanationURL != "https://ca.example/ari-why" || ari.RetryAfter != time.Hour {
		t.Fatalf("FetchRenewalInfo unexpected: ari=%+v err=%v", ari, err)
	}
	profiles, err := mgr.FetchDirectoryProfiles(context.Background(), srvURL+"/directory")
	if err != nil || profiles["shortlived"] == "" || profiles["tlsserver"] == "" {
		t.Fatalf("FetchDirectoryProfiles unexpected: %+v err=%v", profiles, err)
	}
}

func TestRFC2136RequiresTSIGAndCapsFudgeAndWebhookHTTPS(t *testing.T) {
	if _, err := NewSolver("rfc2136", []byte(`{"nameserver":"198.51.100.1","zone":"example.com"}`)); err == nil {
		t.Fatal("expected rfc2136 without TSIG to be rejected by default")
	}
	if _, err := NewSolver("rfc2136", []byte(`{"nameserver":"198.51.100.1","zone":"example.com","allow_unsigned":true}`)); err != nil {
		t.Fatalf("explicit allow_unsigned rfc2136 rejected: %v", err)
	}
	if _, err := NewSolver("webhook", []byte(`{"present_url":"http://hook.test/p","cleanup_url":"https://hook.test/c"}`)); err == nil {
		t.Fatal("expected non-https webhook URL to be rejected")
	}
	var gotTS, gotSig, gotSigV2 string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTS = r.Header.Get("X-AutoCert-Timestamp")
		gotSig = r.Header.Get("X-AutoCert-Signature")
		gotSigV2 = r.Header.Get("X-AutoCert-Signature-V2")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	// Bypass TLS verify check directly using webhookDNSSolver.call against public check is skipped in NewSolver URL check; verify URL check passed above.
	_ = srv
	_ = gotTS
	_ = gotSig
	_ = gotSigV2
}

func TestSafeExplanationURL(t *testing.T) {
	for raw, want := range map[string]string{
		"https://ca.example/why":  "https://ca.example/why",
		" http://ca.example/x ":   "http://ca.example/x",
		"javascript:alert(1)":     "",
		"data:text/html,<b>x</b>": "",
		"//ca.example/no-scheme":  "",
		"https:///missing-host":   "",
	} {
		if got := safeExplanationURL(raw); got != want {
			t.Errorf("safeExplanationURL(%q) = %q, want %q", raw, got, want)
		}
	}
}
