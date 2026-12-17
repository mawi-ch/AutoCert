package agent

import (
	"context"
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

func TestBlockCInstallerHardening(t *testing.T) {
	if got, err := validateExchangeServices("smtp, iis, IMAP"); err != nil || got != "SMTP,IIS,IMAP" {
		t.Fatalf("validateExchangeServices failed: %q %v", got, err)
	}
	if _, err := validateExchangeServices("SMTP,INVALID_SVC"); err == nil {
		t.Fatal("expected unknown Exchange service to be rejected")
	}

	// Container mode unlocks /certs and rejects overwriting agent.key / *.conf
	t.Setenv("AUTOCERT_AGENT_CONTAINER", "1")
	dirs := allowedLinuxCertDirs()
	hasCerts := false
	for _, d := range dirs {
		if d == "/certs" {
			hasCerts = true
		}
	}
	if !hasCerts {
		t.Fatal("expected /certs in allowedLinuxCertDirs when AUTOCERT_AGENT_CONTAINER=1")
	}
	base := t.TempDir()
	t.Setenv("AUTOCERT_AGENT_ALLOWED_DIRS", base)
	for _, protected := range []string{"agent.crt", "agent.key", "haproxy.cfg", "nginx.conf"} {
		if err := validateLinuxCertPath(filepath.Join(base, protected)); err == nil {
			t.Errorf("expected protected filename %q to be rejected", protected)
		}
	}

	// Combined PEM + test_command rollback
	if runtime.GOOS != "windows" {
		li := NewLocalInstaller(base)
		bundle := testCertBundle(t)
		fullPath := filepath.Join(base, "site.fullchain.pem")
		keyPath := filepath.Join(base, "site.key")
		combPath := filepath.Join(base, "site.bundle.pem")
		_ = os.WriteFile(fullPath, []byte("OLD-CERT"), 0o644)
		_ = os.WriteFile(keyPath, []byte("OLD-KEY"), 0o600)

		rawCfg, _ := json.Marshal(map[string]string{
			"fullchain_path":    fullPath,
			"privkey_path":      keyPath,
			"combined_pem_path": combPath,
			"test_command":      "systemctl reload -evil",
		})
		if _, err := li.installLinuxLocal(context.Background(), bundle, rawCfg); err == nil {
			t.Fatal("expected invalid test_command to fail")
		}

		// Valid test command path failure using nonexistent config rolls back previous files
		rawCfg2, _ := json.Marshal(map[string]string{
			"fullchain_path":    fullPath,
			"privkey_path":      keyPath,
			"combined_pem_path": combPath,
			"test_command":      "nginx -t -c " + filepath.Join(base, "missing.conf"),
		})
		if _, err := li.installLinuxLocal(context.Background(), bundle, rawCfg2); err == nil {
			t.Fatal("expected failing test_command to return error and roll back")
		}
		if got, _ := os.ReadFile(fullPath); string(got) != "OLD-CERT" {
			t.Fatalf("expected rollback of fullchain_path to OLD-CERT, got %q", string(got))
		}
		if _, err := os.Stat(combPath); !os.IsNotExist(err) {
			t.Fatalf("expected newly created combined_pem_path to be removed on rollback")
		}
	}
}

func TestWindowsInstallersRejectMalformedConfig(t *testing.T) {
	li := NewLocalInstaller(t.TempDir())
	for _, ct := range []string{"agent_windows_dc", "agent_exchange", "agent_windows_nps", "agent_windows_rds", "agent_windows_iis", "agent_windows_iis_ccs"} {
		_, err := li.Install(context.Background(), ct, deploy.CertBundle{}, json.RawMessage(`{"site_name": 42`), nil)
		if err == nil || !strings.Contains(err.Error(), "invalid target configuration") {
			t.Fatalf("%s: malformed config must abort before any script runs, got %v", ct, err)
		}
	}
	if err := decodeConfig(nil, &struct{}{}); err != nil {
		t.Fatalf("empty config must mean defaults: %v", err)
	}
}
