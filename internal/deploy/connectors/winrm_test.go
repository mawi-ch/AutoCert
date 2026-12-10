package connectors

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/mawi-ch/AutoCert/internal/deploy"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/netguard"
)

func testBundle(t *testing.T) deploy.CertBundle {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "iis01.test"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"iis01.test"}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	return deploy.CertBundle{
		CertPEM:        string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		PrivateKeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})),
		ThumbprintSHA1: "ABC",
	}
}

var (
	reAction = regexp.MustCompile(`<a:Action[^>]*>([^<]+)</a:Action>`)
	reArgs   = regexp.MustCompile(`-EncodedCommand ([A-Za-z0-9+/=]+)`)
)

func decodePS(t *testing.T, b64 string) string {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}

// fakeWSMan replays the four WS-Man calls; the first Receive returns the timeout fault.
func fakeWSMan(t *testing.T, scripts *[]string, exitCode int) http.HandlerFunc {
	var mu sync.Mutex
	timedOut := false
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		m := reAction.FindSubmatch(body)
		if m == nil {
			http.Error(w, "no action", 400)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/soap+xml")
		switch string(m[1]) {
		case wsmanActCreate:
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:rsp="x"><s:Body><rsp:Shell><rsp:ShellId>SHELL-1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
		case wsmanActCommand:
			if !strings.Contains(string(body), "SHELL-1") {
				t.Error("Command ohne ShellId")
			}
			a := reArgs.FindSubmatch(body)
			if a == nil {
				t.Fatal("kein EncodedCommand")
			}
			*scripts = append(*scripts, decodePS(t, string(a[1])))
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:rsp="x"><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-1</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`)
		case wsmanActReceive:
			if !timedOut {
				timedOut = true
				w.WriteHeader(500)
				_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Detail><f:WSManFault xmlns:f="x" Code="2150858793"><f:Message>timeout</f:Message></f:WSManFault></s:Detail></s:Fault></s:Body></s:Envelope>`)
				return
			}
			out := base64.StdEncoding.EncodeToString([]byte("AUTOCERT_OK:ABC\r\n"))
			errOut := base64.StdEncoding.EncodeToString([]byte(`#< CLIXML <Objs><S S="Error">Zugriff verweigert_x000D__x000A_</S></Objs>`))
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:rsp="x"><s:Body><rsp:ReceiveResponse>`+
				`<rsp:Stream Name="stdout" CommandId="CMD-1">`+out+`</rsp:Stream>`+
				`<rsp:Stream Name="stderr" CommandId="CMD-1">`+errOut+`</rsp:Stream>`+
				`<rsp:CommandState CommandId="CMD-1" State="`+wsmanStateDone+`"><rsp:ExitCode>`+itoa(exitCode)+`</rsp:ExitCode></rsp:CommandState>`+
				`</rsp:ReceiveResponse></s:Body></s:Envelope>`)
		case wsmanActDelete:
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body/></s:Envelope>`)
		default:
			http.Error(w, "unknown action", 400)
		}
	}
}

func itoa(i int) string { return big.NewInt(int64(i)).String() }

func serverCfg(t *testing.T, srv *httptest.Server, pin string, role string) json.RawMessage {
	u, _ := url.Parse(srv.URL)
	cfg, _ := json.Marshal(map[string]any{"host": u.Hostname(), "port": json.Number(u.Port()), "cert_sha256": pin, "role": role, "iis_site": "Web's Site"})
	return cfg
}

func pinOf(srv *httptest.Server) string {
	sum := sha256.Sum256(srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

func TestWinRMDeploy(t *testing.T) {
	netguard.AllowLoopbackForTesting(t)
	var scripts []string
	srv := httptest.NewTLSServer(fakeWSMan(t, &scripts, 0))
	defer srv.Close()
	creds := json.RawMessage(`{"username":"FIRMA\\svc","password":"pw"}`)
	bundle := testBundle(t)

	res, err := (&WinRMConnector{}).Deploy(context.Background(), bundle, serverCfg(t, srv, pinOf(srv), "iis"), creds)
	if err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if res.MessageKey != "msg.deploy.ok_winrm_iis" || !strings.Contains(res.Text(i18n.Default), "IIS") {
		t.Errorf("Meldung: %q (%s)", res.Text(i18n.Default), res.MessageKey)
	}
	if len(scripts) < 2 {
		t.Fatalf("erwartet Stück- und Abschlussbefehl, bekommen %d", len(scripts))
	}
	final := scripts[len(scripts)-1]
	for _, want := range []string{"Remove-Item -LiteralPath $tmp", "X509Certificate2Collection", "AddSslCertificate", "'Web''s Site'", "AUTOCERT_OK:"} {
		if !strings.Contains(final, want) {
			t.Errorf("Abschlussskript ohne %q", want)
		}
	}
	all := strings.Join(scripts, "\n")
	if strings.Contains(all, "PRIVATE KEY") {
		t.Error("Klartext-Schlüssel darf nie übertragen werden")
	}
	for _, s := range scripts[:len(scripts)-1] {
		if !strings.HasPrefix(s, "[IO.File]::AppendAllText") || len(s) > winrmChunk+200 {
			t.Errorf("unerwarteter Stückbefehl (%d Zeichen)", len(s))
		}
	}
}

func TestWinRMErrors(t *testing.T) {
	netguard.AllowLoopbackForTesting(t)
	bundle := testBundle(t)
	creds := json.RawMessage(`{"username":"svc","password":"pw"}`)

	var scripts []string
	srv := httptest.NewTLSServer(fakeWSMan(t, &scripts, 1))
	defer srv.Close()
	// Wrong thumbprint: no connection, credentials are not sent.
	if _, err := (&WinRMConnector{}).Deploy(context.Background(), bundle, serverCfg(t, srv, strings.Repeat("0", 64), "store"), creds); err == nil || !strings.Contains(err.Error(), "thumbprint") {
		t.Errorf("falscher Fingerabdruck: %v", err)
	}
	// Without a thumbprint the normal certificate check applies (the test certificate is not trusted).
	if _, err := (&WinRMConnector{}).Deploy(context.Background(), bundle, serverCfg(t, srv, "", "store"), creds); err == nil {
		t.Error("unbekanntes Zertifikat ohne Fingerabdruck muss abgelehnt werden")
	}
	// Exit code ≠ 0: readable error message from CLIXML.
	_, err := (&WinRMConnector{}).Deploy(context.Background(), bundle, serverCfg(t, srv, pinOf(srv), "store"), creds)
	if err == nil || !strings.Contains(err.Error(), "Zugriff verweigert") {
		t.Errorf("PowerShell-Fehler: %v", err)
	}

	unauth := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(401) }))
	defer unauth.Close()
	if _, err := (&WinRMConnector{}).Deploy(context.Background(), bundle, serverCfg(t, unauth, pinOf(unauth), "store"), creds); err == nil || !strings.Contains(err.Error(), "sign-in rejected") {
		t.Errorf("401: %v", err)
	}
}

func TestWinRMValidateConfig(t *testing.T) {
	c := &WinRMConnector{}
	for _, bad := range []string{`{}`, `{"host":"a b"}`, `{"host":"x","port":70000}`, `{"host":"x","role":"exchange"}`, `{"host":"x","cert_sha256":"abc"}`} {
		if c.ValidateConfig(json.RawMessage(bad)) == nil {
			t.Errorf("%s sollte abgelehnt werden", bad)
		}
	}
	if err := c.ValidateConfig(json.RawMessage(`{"host":"iis01.firma.intern","cert_sha256":"` + strings.Repeat("AB:", 31) + `AB"}`)); err != nil {
		t.Errorf("gültige Konfiguration abgelehnt: %v", err)
	}
	if (&WinRMJEAConnector{}).ValidateConfig(json.RawMessage(`{"host":"x"}`)) == nil {
		t.Error("winrm_jea muss mit Hinweis abgelehnt werden")
	}
}
