package updater

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"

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
	sum := sha256.Sum256(newBinary)
	if hex.EncodeToString(sum[:]) != manifest.SHA256Hex {
		return errors.New("agent-update abgebrochen: SHA-256 Prüfsumme stimmt nicht überein")
	}
	if !acrypto.VerifyReleaseArtifact(pubKey, manifest.Version, manifest.OSArch, newBinary, manifest.SignatureB64) {
		return errors.New("agent-update abgebrochen: Ed25519-Signaturprüfung fehlgeschlagen")
	}

	stagedPath := currentExecPath + ".new"
	backupPath := currentExecPath + ".prev"
	if err := os.WriteFile(stagedPath, newBinary, 0o755); err != nil {
		return fmt.Errorf("neues Agent-Binary konnte nicht geschrieben werden: %w", err)
	}

	// Run the self-test of the new binary BEFORE the swap!
	testCmd := exec.Command(stagedPath, "--self-test")
	if out, err := testCmd.CombinedOutput(); err != nil {
		_ = os.Remove(stagedPath)
		return fmt.Errorf("neues Agent-Binary bestand Selbsttest nicht: %w (%s)", err, string(out))
	}

	_ = os.Remove(backupPath)
	if err := os.Rename(currentExecPath, backupPath); err != nil {
		_ = os.Remove(stagedPath)
		return err
	}
	if err := os.Rename(stagedPath, currentExecPath); err != nil {
		// Immediate rollback to the working previous version!
		_ = os.Rename(backupPath, currentExecPath)
		return fmt.Errorf("austausch fehlgeschlagen, Rollback durchgeführt: %w", err)
	}
	return nil
}
