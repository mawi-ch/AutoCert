package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/deploy"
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
