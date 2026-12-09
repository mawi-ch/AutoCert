package updater

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
)

func signedManifest(t *testing.T, priv ed25519.PrivateKey, version, osArch string, bin []byte) ReleaseManifest {
	t.Helper()
	sum := sha256.Sum256(bin)
	return ReleaseManifest{
		Version:      version,
		OSArch:       osArch,
		SHA256Hex:    hex.EncodeToString(sum[:]),
		SignatureB64: acrypto.SignReleaseArtifact(priv, version, osArch, bin),
		DownloadURL:  "https://example.com/agent",
	}
}

func TestCompareVersions(t *testing.T) {
	if compareVersions("0.9.8-alpha", "0.9.7-alpha") <= 0 {
		t.Fatal("expected 0.9.8-alpha > 0.9.7-alpha")
	}
	if compareVersions("0.9.7", "0.9.7-alpha") <= 0 {
		t.Fatal("expected release 0.9.7 > prerelease 0.9.7-alpha")
	}
	if compareVersions("0.9.7-alpha", "0.9.7-alpha") != 0 {
		t.Fatal("expected equal versions to compare 0")
	}
	if compareVersions("0.9.6", "0.9.7-alpha") >= 0 {
		t.Fatal("expected 0.9.6 < 0.9.7-alpha")
	}
	if compareVersions("v1.0.0", "0.9.9") <= 0 {
		t.Fatal("expected v1.0.0 > 0.9.9")
	}
}

func TestApplySignedAgentUpdateCheckedRejectsInvalidInputs(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bin := []byte("fake-binary")
	osArch := runtime.GOOS + "/" + runtime.GOARCH
	execPath := filepath.Join(t.TempDir(), "autocert-agent")

	// Empty version
	m := signedManifest(t, priv, "", osArch, bin)
	if err := ApplySignedAgentUpdateChecked(pub, "0.9.7-alpha", osArch, m, bin, execPath); err == nil {
		t.Fatal("expected empty version to be rejected")
	}

	// Wrong OS/Arch
	wrongArch := "freebsd/arm64"
	m = signedManifest(t, priv, "0.9.8-alpha", wrongArch, bin)
	if err := ApplySignedAgentUpdateChecked(pub, "0.9.7-alpha", osArch, m, bin, execPath); err == nil {
		t.Fatal("expected OS/arch mismatch to be rejected")
	}

	// Downgrade and same-version replay
	for _, ver := range []string{"0.9.7-alpha", "0.9.6"} {
		m = signedManifest(t, priv, ver, osArch, bin)
		if err := ApplySignedAgentUpdateChecked(pub, "0.9.7-alpha", osArch, m, bin, execPath); err == nil {
			t.Errorf("expected version %q <= 0.9.7-alpha to be rejected", ver)
		}
	}

	// SHA-256 mismatch
	m = signedManifest(t, priv, "0.9.8-alpha", osArch, bin)
	m.SHA256Hex = strings.Repeat("0", 64)
	if err := ApplySignedAgentUpdateChecked(pub, "0.9.7-alpha", osArch, m, bin, execPath); err == nil {
		t.Fatal("expected SHA-256 mismatch to be rejected")
	}

	// Bad Ed25519 signature
	m = signedManifest(t, priv, "0.9.8-alpha", osArch, bin)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := ApplySignedAgentUpdateChecked(otherPub, "0.9.7-alpha", osArch, m, bin, execPath); err == nil {
		t.Fatal("expected invalid signature to be rejected")
	}
}
