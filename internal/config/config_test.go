package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseCIDRListAndHelpers(t *testing.T) {
	nets, err := ParseCIDRList("127.0.0.1; 10.0.0.0/8\n::1")
	if err != nil {
		t.Fatalf("ParseCIDRList: %v", err)
	}
	if len(nets) != 3 {
		t.Fatalf("expected 3 CIDRs, got %d", len(nets))
	}
	if _, err := ParseCIDRList("10.0.0.0/8, not-a-cidr"); err == nil {
		t.Fatal("expected invalid CIDR to return error")
	}

	t.Setenv("AUTOCERT_TEST_STR", "  val  ")
	t.Setenv("AUTOCERT_TEST_INT", "42")
	t.Setenv("AUTOCERT_TEST_BOOL", "yes")
	if got := getEnv("AUTOCERT_TEST_STR", "def"); got != "val" {
		t.Fatalf("getEnv=%q, want val", got)
	}
	if got := getEnvInt("AUTOCERT_TEST_INT", 7); got != 42 {
		t.Fatalf("getEnvInt=%d, want 42", got)
	}
	if !getEnvBool("AUTOCERT_TEST_BOOL", false) {
		t.Fatal("getEnvBool('yes') should be true")
	}
	t.Setenv("AUTOCERT_TEST_INT", "abc")
	if got := getEnvInt("AUTOCERT_TEST_INT", 7); got != 7 {
		t.Fatalf("invalid int should fall back to 7, got %d", got)
	}
}

func TestLoadOrInitMasterKeyAndListenerConflict(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "secrets", "mk")
	if _, err := LoadOrInitMasterKey(keyPath, false); err == nil {
		t.Fatal("expected error when key missing and allowAutoCreate=false")
	}
	k1, err := LoadOrInitMasterKey(keyPath, true)
	if err != nil || len(k1) != 32 {
		t.Fatalf("LoadOrInitMasterKey auto-create: len=%d err=%v", len(k1), err)
	}
	k2, err := LoadOrInitMasterKey(keyPath, false)
	if err != nil || string(k1) != string(k2) {
		t.Fatalf("reloaded master key mismatch: err=%v", err)
	}

	badPath := filepath.Join(t.TempDir(), "bad_mk")
	_ = os.WriteFile(badPath, []byte("too-short"), 0o600)
	if _, err := LoadOrInitMasterKey(badPath, false); err == nil {
		t.Fatal("expected short master key to be rejected")
	}

	t.Setenv("AUTOCERT_ADMIN_LISTEN_ADDR", ":8443")
	t.Setenv("AUTOCERT_ENROLL_LISTEN_ADDR", ":8443")
	if _, err := LoadServerConfig(); err == nil {
		t.Fatal("expected duplicate listener port to fail")
	}
}

// The bootstrap CA lives next to the server certificate; it must default into the data dir
// so it survives container recreation (agents pin it).
func TestTLSFilesDefaultToDataDir(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AUTOCERT_DATA_DIR", dir)
	t.Setenv("AUTOCERT_TLS_CERT_FILE", "")
	t.Setenv("AUTOCERT_TLS_KEY_FILE", "")
	cfg, err := LoadServerConfig()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "tls", "server.crt"); cfg.TLSCertFile != want {
		t.Fatalf("TLSCertFile = %q, want %q", cfg.TLSCertFile, want)
	}
	if want := filepath.Join(dir, "tls", "server.key"); cfg.TLSKeyFile != want {
		t.Fatalf("TLSKeyFile = %q, want %q", cfg.TLSKeyFile, want)
	}
}
