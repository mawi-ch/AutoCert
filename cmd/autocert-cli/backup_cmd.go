package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/mawi-ch/AutoCert/internal/config"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
)

// openBackupFile decrypts a backup file offline with the master key (AUTOCERT_MASTER_KEY_FILE).
func openBackupFile(path string) ([]byte, error) {
	keyFile := envOr("AUTOCERT_MASTER_KEY_FILE", "./secrets/autocert_master_key")
	kek, err := config.LoadOrInitMasterKey(keyFile, false)
	if err != nil {
		return nil, fmt.Errorf("Master-Key %s: %w", keyFile, err)
	}
	vault, err := acrypto.NewConfigurableEnvelopeVault(kek, true)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return vault.OpenBackup(raw)
}

// backupVerify checks decryption, authenticity and JSON structure and prints a short summary.
func backupVerify(path string) error {
	plain, err := openBackupFile(path)
	if err != nil {
		return err
	}
	var state map[string]json.RawMessage
	if err := json.Unmarshal(plain, &state); err != nil {
		return fmt.Errorf("snapshot is not valid JSON: %w", err)
	}
	fmt.Printf("OK: %s is authentic and can be decrypted (%d bytes, %d top-level fields)\n", path, len(plain), len(state))
	return nil
}

// backupExtract writes the decrypted snapshot (which still contains sealed secrets) with mode 0600.
func backupExtract(path, out string) error {
	plain, err := openBackupFile(path)
	if err != nil {
		return err
	}
	if _, err := os.Stat(out); err == nil {
		return fmt.Errorf("%s already exists – refusing to overwrite", out)
	}
	if err := os.WriteFile(out, plain, 0o600); err != nil {
		return err
	}
	fmt.Printf("Snapshot written to %s (mode 0600). Delete the file securely after use.\n", out)
	return nil
}
