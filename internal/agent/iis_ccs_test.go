package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/deploy"
	"github.com/mawi-ch/AutoCert/internal/deploy/winps"
	"software.sslmate.com/src/go-pkcs12"
)

func TestIISCentralStoreWritesOnePFXPerName(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "www.example.ch"},
		DNSNames: []string{"www.example.ch", "*.Example.ch"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	bundle := deploy.CertBundle{
		CertPEM:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		PrivateKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
	}
	dir := t.TempDir()
	cfg, _ := json.Marshal(map[string]string{"ccs_path": dir})
	creds := json.RawMessage(`{"pfx_password":"Ccs-Secret-1"}`)

	if _, err := installIISCentralStore(bundle, cfg, creds); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"www.example.ch.pfx", "_.example.ch.pfx"} {
		data, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if _, c, err := pkcs12.Decode(data, "Ccs-Secret-1"); err != nil || c.SerialNumber.Int64() != 1 {
			t.Fatalf("%s: not readable with the store password: %v", f, err)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Fatalf("temporary files left behind: %v", entries)
	}

	for name, c := range map[string][2]json.RawMessage{
		"relative path":    {json.RawMessage(`{"ccs_path":"certs"}`), creds},
		"missing folder":   {json.RawMessage(`{"ccs_path":"` + filepath.ToSlash(filepath.Join(dir, "nope")) + `"}`), creds},
		"missing password": {cfg, json.RawMessage(`{}`)},
	} {
		if _, err := installIISCentralStore(bundle, c[0], c[1]); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func ccsBundle(t *testing.T, serial int64, names ...string) deploy.CertBundle {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	sum := sha1.Sum(der)
	return deploy.CertBundle{
		CertPEM:        string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		PrivateKeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		ThumbprintSHA1: strings.ToUpper(hex.EncodeToString(sum[:])),
	}
}

func TestIISCentralStoreRemovesOnlyReplacedFiles(t *testing.T) {
	dir := t.TempDir()
	cfg, _ := json.Marshal(map[string]string{"ccs_path": dir})
	creds := json.RawMessage(`{"pfx_password":"Ccs-Secret-1"}`)
	old := ccsBundle(t, 1, "www.example.ch", "shop.example.ch")
	if _, err := installIISCentralStore(old, cfg, creds); err != nil {
		t.Fatal(err)
	}
	// Files of another certificate and with another password must survive.
	other := ccsBundle(t, 2, "intranet.example.ch")
	if _, err := installIISCentralStore(other, cfg, creds); err != nil {
		t.Fatal(err)
	}
	foreign, _ := winps.PFXWithPassword(old.CertPEM, "", old.PrivateKeyPEM, "other-password")
	_ = os.WriteFile(filepath.Join(dir, "legacy.example.ch.pfx"), foreign, 0o600)

	renewed := ccsBundle(t, 3, "www.example.ch")
	renewed.PreviousThumbprintSHA1 = old.ThumbprintSHA1
	res, err := installIISCentralStore(renewed, cfg, creds)
	if err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]bool{"www.example.ch.pfx": true, "shop.example.ch.pfx": false, "intranet.example.ch.pfx": true, "legacy.example.ch.pfx": true} {
		if _, err := os.Stat(filepath.Join(dir, f)); (err == nil) != want {
			t.Errorf("%s: exists=%v, want %v", f, err == nil, want)
		}
	}
	if !strings.Contains(res.Text("en"), "removed: shop.example.ch.pfx") {
		t.Fatalf("result must name the removed file: %s", res.Text("en"))
	}
}
