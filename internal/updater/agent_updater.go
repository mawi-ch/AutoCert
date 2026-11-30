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

// ReleaseManifest beschreibt ein kryptografisch signiertes Agent-Update.
type ReleaseManifest struct {
	Version      string `json:"version"`
	OSArch       string `json:"os_arch"`
	SHA256Hex    string `json:"sha256_hex"`
	SignatureB64 string `json:"signature_b64"`
	DownloadURL  string `json:"download_url"`
}

// ApplySignedAgentUpdate verifiziert SHA-256 + Ed25519-Signatur des heruntergeladenen Binaries,
// führt einen Selbsttest (--self-test) aus und tauscht das laufende Agent-Binary atomar mit Rollback-Schutz aus.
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

	// Selbsttest des neuen Binaries VOR dem Austausch ausführen!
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
		// Sofortiges Rollback auf die funktionierende Vorversion!
		_ = os.Rename(backupPath, currentExecPath)
		return fmt.Errorf("austausch fehlgeschlagen, Rollback durchgeführt: %w", err)
	}
	return nil
}
