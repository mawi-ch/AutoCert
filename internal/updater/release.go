package updater

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
)

// OfficialAgentKeyHex is the Ed25519 public key that signs official agent releases in the GitHub release
// workflow (secret AGENT_SIGNING_KEY). It is built into the agent so a compromised AutoCert server cannot
// push foreign code to the systems running an agent. Own builds pass another key with --release-pubkey.
const OfficialAgentKeyHex = "675460cbb1b118b15a4132293bec67769bd2088558eb730b6301a4578e89e796"

// ReleaseSetFile is the release asset listing the signed agent binaries of one version.
const ReleaseSetFile = "agent-release.json"

// agentFiles maps the os/arch an agent reports to its release file name.
var agentFiles = map[string]string{
	"windows/amd64": "autocert-agent-windows-amd64.exe",
	"linux/amd64":   "autocert-agent-linux-amd64",
	"linux/arm64":   "autocert-agent-linux-arm64",
}

// AgentFileName returns the release file of an os/arch ("linux/amd64").
func AgentFileName(osArch string) (string, bool) {
	f, ok := agentFiles[osArch]
	return f, ok
}

// ReleaseFile is one signed agent binary.
type ReleaseFile struct {
	OSArch       string `json:"os_arch"`
	File         string `json:"file"`
	SHA256Hex    string `json:"sha256_hex"`
	SignatureB64 string `json:"signature_b64"`
}

// ReleaseSet lists the signed agent binaries of one version (agent-release.json).
type ReleaseSet struct {
	Version string        `json:"version"`
	Files   []ReleaseFile `json:"files"`
}

// ParsePublicKey decodes a hex Ed25519 public key; an empty key means updates are not possible.
func ParsePublicKey(pubHex string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(pubHex))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("no valid Ed25519 release public key configured")
	}
	return ed25519.PublicKey(b), nil
}

// SignReleaseSet signs the agent binaries (file name -> content) of a version.
func SignReleaseSet(priv ed25519.PrivateKey, version string, files map[string][]byte) (*ReleaseSet, error) {
	if strings.TrimSpace(version) == "" {
		return nil, errors.New("version is missing")
	}
	rs := &ReleaseSet{Version: version}
	for _, osArch := range []string{"linux/amd64", "linux/arm64", "windows/amd64"} { // fixed order
		name := agentFiles[osArch]
		data, ok := files[name]
		if !ok {
			continue
		}
		sum := sha256.Sum256(data)
		rs.Files = append(rs.Files, ReleaseFile{
			OSArch:       osArch,
			File:         name,
			SHA256Hex:    hex.EncodeToString(sum[:]),
			SignatureB64: acrypto.SignReleaseArtifact(priv, version, osArch, data),
		})
	}
	if len(rs.Files) != len(files) {
		return nil, errors.New("unknown agent file name (expected autocert-agent-<os>-<arch>[.exe])")
	}
	return rs, nil
}

// ParseReleaseSet reads agent-release.json and checks its structure (not the signatures).
func ParseReleaseSet(data []byte) (*ReleaseSet, error) {
	var rs ReleaseSet
	if err := json.Unmarshal(data, &rs); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON: %w", ReleaseSetFile, err)
	}
	if strings.TrimSpace(rs.Version) == "" || len(rs.Files) == 0 {
		return nil, fmt.Errorf("%s lists no version or no files", ReleaseSetFile)
	}
	for _, f := range rs.Files {
		if name, ok := agentFiles[f.OSArch]; !ok || name != f.File {
			return nil, fmt.Errorf("%s: unexpected file %q for %q", ReleaseSetFile, f.File, f.OSArch)
		}
	}
	return &rs, nil
}

// Entry returns the entry of an os/arch.
func (rs *ReleaseSet) Entry(osArch string) (ReleaseFile, bool) {
	for _, f := range rs.Files {
		if f.OSArch == osArch {
			return f, true
		}
	}
	return ReleaseFile{}, false
}

// Verify checks a binary against its entry: checksum and Ed25519 signature over version, os/arch and digest.
func (rs *ReleaseSet) Verify(pub ed25519.PublicKey, osArch string, data []byte) error {
	e, ok := rs.Entry(osArch)
	if !ok {
		return fmt.Errorf("release %s has no agent for %s", rs.Version, osArch)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != e.SHA256Hex {
		return fmt.Errorf("%s: SHA-256 checksum does not match", e.File)
	}
	if !acrypto.VerifyReleaseArtifact(pub, rs.Version, osArch, data, e.SignatureB64) {
		return fmt.Errorf("%s: Ed25519 signature check failed", e.File)
	}
	return nil
}

// Manifest builds the job payload for an agent; downloadPath is a path on the agent listener.
func (rs *ReleaseSet) Manifest(osArch, downloadPath string) (ReleaseManifest, bool) {
	e, ok := rs.Entry(osArch)
	if !ok {
		return ReleaseManifest{}, false
	}
	return ReleaseManifest{Version: rs.Version, OSArch: osArch, SHA256Hex: e.SHA256Hex, SignatureB64: e.SignatureB64, DownloadURL: downloadPath}, true
}

// Newer reports whether version a is newer than b (same rules as the anti-downgrade check).
func Newer(a, b string) bool { return compareVersions(a, b) > 0 }
