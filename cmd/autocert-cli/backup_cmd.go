package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/mawi-ch/AutoCert/internal/config"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
)

// openBackupFile entschlüsselt eine Backup-Datei offline mit dem Master-Key (AUTOCERT_MASTER_KEY_FILE).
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

// backupVerify prüft Entschlüsselung, Authentizität und JSON-Struktur und gibt eine Kurzübersicht aus.
func backupVerify(path string) error {
	plain, err := openBackupFile(path)
	if err != nil {
		return err
	}
	var state map[string]json.RawMessage
	if err := json.Unmarshal(plain, &state); err != nil {
		return fmt.Errorf("Snapshot ist kein gültiges JSON: %w", err)
	}
	fmt.Printf("OK: %s ist authentisch und entschlüsselbar (%d Bytes, %d Top-Level-Felder)\n", path, len(plain), len(state))
	return nil
}

// backupExtract schreibt den entschlüsselten Snapshot (enthält weiterhin versiegelte Geheimnisse) mit Rechten 0600.
func backupExtract(path, out string) error {
	plain, err := openBackupFile(path)
	if err != nil {
		return err
	}
	if _, err := os.Stat(out); err == nil {
		return fmt.Errorf("%s existiert bereits – bitte nicht überschreiben", out)
	}
	if err := os.WriteFile(out, plain, 0o600); err != nil {
		return err
	}
	fmt.Printf("Snapshot nach %s geschrieben (Rechte 0600). Datei nach Gebrauch sicher löschen.\n", out)
	return nil
}
