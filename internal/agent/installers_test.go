package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/deploy"
)

func testCertBundle(t *testing.T) deploy.CertBundle {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return deploy.CertBundle{
		CertPEM:       certPEM,
		FullChainPEM:  certPEM,
		PrivateKeyPEM: keyPEM,
	}
}

func TestValidateLinuxCertPath(t *testing.T) {
	base := t.TempDir()
	t.Setenv("AUTOCERT_AGENT_ALLOWED_DIRS", base)

	allowedFile := filepath.Join(base, "nginx", "app.crt")
	if err := validateLinuxCertPath(allowedFile); err != nil {
		t.Fatalf("expected allowed path to pass, got %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := validateLinuxCertPath("/etc/ssl/autocert/site.pem"); err != nil {
			t.Fatalf("expected /etc/ssl subpath to pass, got %v", err)
		}
		for _, bad := range []string{
			"",
			"relative/path.crt",
			"/etc/shadow",
			"/root/.ssh/authorized_keys",
			"/etc/ssl/../shadow",
			"/etc/ssl",
		} {
			if err := validateLinuxCertPath(bad); err == nil {
				t.Errorf("expected error for disallowed path %q", bad)
			}
		}
	}

	// Symlink file target must be rejected
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "target.pem")
	_ = os.WriteFile(outsideFile, []byte("x"), 0o600)
	symFile := filepath.Join(base, "link.pem")
	if err := os.Symlink(outsideFile, symFile); err == nil {
		if err := validateLinuxCertPath(symFile); err == nil {
			t.Fatalf("expected symlink file target to be rejected")
		}
	}

	// Symlinked directory escaping allowed base must be rejected
	symDir := filepath.Join(base, "escape")
	if err := os.Symlink(outside, symDir); err == nil {
		if err := validateLinuxCertPath(filepath.Join(symDir, "cert.pem")); err == nil {
			t.Fatalf("expected symlink parent escape to be rejected")
		}
	}
}

func TestBuildWinCertImportPreludeUsesEnvNotScript(t *testing.T) {
	bundle := testCertBundle(t)
	env, script, err := buildWinCertImportPrelude(bundle)
	if err != nil {
		t.Fatalf("buildWinCertImportPrelude: %v", err)
	}
	var b64Val, pwVal string
	for _, entry := range env {
		if v, ok := strings.CutPrefix(entry, "AUTOCERT_PFX_B64="); ok {
			b64Val = v
		}
		if v, ok := strings.CutPrefix(entry, "AUTOCERT_PFX_PW="); ok {
			pwVal = v
		}
	}
	if b64Val == "" || pwVal == "" {
		t.Fatalf("expected AUTOCERT_PFX_B64 and AUTOCERT_PFX_PW in env")
	}
	if strings.Contains(script, b64Val) || strings.Contains(script, pwVal) {
		t.Fatalf("secrets leaked into PowerShell script text")
	}
	if !strings.Contains(script, "$env:AUTOCERT_PFX_B64") || !strings.Contains(script, "Remove-Item Env:AUTOCERT_PFX_B64,Env:AUTOCERT_PFX_PW") {
		t.Fatalf("prelude does not read and clear env secrets cleanly")
	}
}
