package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
)

// ReleaseManifest describes a cryptographically signed agent update.
type ReleaseManifest struct {
	Version      string `json:"version"`
	OSArch       string `json:"os_arch"`
	SHA256Hex    string `json:"sha256_hex"`
	SignatureB64 string `json:"signature_b64"`
	DownloadURL  string `json:"download_url"`
}

// ApplySignedAgentUpdate verifies the SHA-256 + Ed25519 signature of the downloaded binary,
// runs a self-test (--self-test) and atomically swaps the running agent binary with rollback protection.
func ApplySignedAgentUpdate(pubKey ed25519.PublicKey, manifest ReleaseManifest, newBinary []byte, currentExecPath string) error {
	return ApplySignedAgentUpdateChecked(pubKey, "", runtime.GOOS+"/"+runtime.GOARCH, manifest, newBinary, currentExecPath)
}

// ApplySignedAgentUpdateChecked enforces target OS/arch matching and strict version progression
// (anti-downgrade) in addition to SHA-256 + Ed25519 signature checks and self-test execution.
func ApplySignedAgentUpdateChecked(pubKey ed25519.PublicKey, currentVersion, expectedOSArch string, manifest ReleaseManifest, newBinary []byte, currentExecPath string) error {
	if strings.TrimSpace(manifest.Version) == "" {
		return errors.New("agent update aborted: manifest version is missing")
	}
	if expectedOSArch != "" && manifest.OSArch != expectedOSArch {
		return fmt.Errorf("agent update aborted: manifest os_arch %q does not match %q", manifest.OSArch, expectedOSArch)
	}
	if currentVersion != "" && compareVersions(manifest.Version, currentVersion) <= 0 {
		return fmt.Errorf("agent update aborted: version %q is not newer than running %q", manifest.Version, currentVersion)
	}
	sum := sha256.Sum256(newBinary)
	if hex.EncodeToString(sum[:]) != manifest.SHA256Hex {
		return errors.New("agent update aborted: SHA-256 checksum does not match")
	}
	if !acrypto.VerifyReleaseArtifact(pubKey, manifest.Version, manifest.OSArch, newBinary, manifest.SignatureB64) {
		return errors.New("agent update aborted: Ed25519 signature check failed")
	}

	suffix := ".tmp"
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	tmp, err := os.CreateTemp(filepath.Dir(currentExecPath), ".autocert-update-*"+suffix)
	if err != nil {
		return fmt.Errorf("new agent binary could not be staged: %w", err)
	}
	stagedPath := tmp.Name()
	if _, err := tmp.Write(newBinary); err != nil {
		_ = tmp.Close()
		_ = os.Remove(stagedPath)
		return fmt.Errorf("new agent binary could not be written: %w", err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		_ = os.Remove(stagedPath)
		return fmt.Errorf("new agent binary chmod failed: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(stagedPath)
		return fmt.Errorf("new agent binary close failed: %w", err)
	}
	backupPath := currentExecPath + ".prev"

	// Run the self-test of the new binary BEFORE the swap with a bounded timeout!
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	testCmd := exec.CommandContext(ctx, stagedPath, "--self-test")
	if out, err := testCmd.CombinedOutput(); err != nil {
		_ = os.Remove(stagedPath)
		return fmt.Errorf("new agent binary failed the self-test: %w (%s)", err, string(out))
	}

	_ = os.Remove(backupPath)
	if err := os.Rename(currentExecPath, backupPath); err != nil {
		_ = os.Remove(stagedPath)
		return err
	}
	if err := os.Rename(stagedPath, currentExecPath); err != nil {
		// Immediate rollback to the working previous version!
		_ = os.Rename(backupPath, currentExecPath)
		return fmt.Errorf("swap failed, rollback done: %w", err)
	}
	return nil
}

func compareVersions(a, b string) int {
	pa, preA := splitVersion(a)
	pb, preB := splitVersion(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case preA == "" && preB == "":
		return 0
	case preA == "":
		return 1
	case preB == "":
		return -1
	}
	partsA := strings.Split(preA, ".")
	partsB := strings.Split(preB, ".")
	for i := 0; i < len(partsA) || i < len(partsB); i++ {
		if i >= len(partsA) {
			return -1
		}
		if i >= len(partsB) {
			return 1
		}
		na, errA := strconv.Atoi(partsA[i])
		nb, errB := strconv.Atoi(partsB[i])
		if errA == nil && errB == nil {
			if na != nb {
				if na < nb {
					return -1
				}
				return 1
			}
			continue
		}
		if partsA[i] != partsB[i] {
			if partsA[i] < partsB[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func splitVersion(v string) ([3]int, string) {
	v = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), "v"))
	if idx := strings.IndexByte(v, '+'); idx >= 0 {
		v = v[:idx]
	}
	core, pre, _ := strings.Cut(v, "-")
	var nums [3]int
	parts := strings.Split(core, ".")
	for i := 0; i < 3 && i < len(parts); i++ {
		n, _ := strconv.Atoi(parts[i])
		nums[i] = n
	}
	return nums, pre
}
