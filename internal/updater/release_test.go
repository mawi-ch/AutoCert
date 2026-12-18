package updater

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func TestOfficialAgentKeyParses(t *testing.T) {
	if _, err := ParsePublicKey(OfficialAgentKeyHex); err != nil {
		t.Fatalf("official agent key: %v", err)
	}
}

func TestReleaseSetSignAndVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	otherPub, _, _ := ed25519.GenerateKey(nil)
	files := map[string][]byte{
		"autocert-agent-linux-amd64":       []byte("linux binary"),
		"autocert-agent-windows-amd64.exe": []byte("windows binary"),
	}
	rs, err := SignReleaseSet(priv, "0.9.14-alpha", files)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rs)
	parsed, err := ParseReleaseSet(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.Verify(pub, "linux/amd64", files["autocert-agent-linux-amd64"]); err != nil {
		t.Fatalf("valid binary rejected: %v", err)
	}
	cases := map[string]error{
		"other key":       parsed.Verify(otherPub, "linux/amd64", files["autocert-agent-linux-amd64"]),
		"tampered binary": parsed.Verify(pub, "linux/amd64", []byte("linux binarY")),
		"wrong os/arch":   parsed.Verify(pub, "windows/amd64", files["autocert-agent-linux-amd64"]),
		"missing os/arch": parsed.Verify(pub, "linux/arm64", files["autocert-agent-linux-amd64"]),
	}
	for name, err := range cases {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A signature is bound to the version: relabelling an old release as new must fail.
	parsed.Version = "0.9.99-alpha"
	if parsed.Verify(pub, "linux/amd64", files["autocert-agent-linux-amd64"]) == nil {
		t.Error("relabelled version accepted")
	}
}

func TestReleaseSetRejectsUnknownFiles(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	if _, err := SignReleaseSet(priv, "1.0.0", map[string][]byte{"evil.sh": []byte("x")}); err == nil {
		t.Error("unknown file signed")
	}
	bad := `{"version":"1.0.0","files":[{"os_arch":"linux/amd64","file":"../../etc/passwd"}]}`
	if _, err := ParseReleaseSet([]byte(bad)); err == nil {
		t.Error("path in file name accepted")
	}
	if _, err := ParsePublicKey(""); err == nil {
		t.Error("empty key accepted")
	}
	pub, _, _ := ed25519.GenerateKey(nil)
	if _, err := ParsePublicKey(hex.EncodeToString(pub)); err != nil {
		t.Error(err)
	}
}

func TestManifestUsesAgentPath(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	rs, _ := SignReleaseSet(priv, "1.0.0", map[string][]byte{"autocert-agent-linux-arm64": []byte("a")})
	m, ok := rs.Manifest("linux/arm64", "/agent/v1/x/release/autocert-agent-linux-arm64")
	if !ok || m.Version != "1.0.0" || m.DownloadURL != "/agent/v1/x/release/autocert-agent-linux-arm64" || m.SHA256Hex == "" {
		t.Errorf("unexpected manifest %+v", m)
	}
	if !Newer("0.9.14-alpha", "0.9.13-alpha") || Newer("0.9.13-alpha", "0.9.13-alpha") {
		t.Error("Newer")
	}
}
