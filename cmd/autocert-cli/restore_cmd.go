package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// backupPassword liest das Passwort aus AUTOCERT_BACKUP_PASSWORD_FILE oder als erste Zeile von stdin.
func backupPassword() (string, error) {
	if f := os.Getenv("AUTOCERT_BACKUP_PASSWORD_FILE"); f != "" {
		raw, err := os.ReadFile(f)
		return strings.TrimRight(string(raw), "\r\n"), err
	}
	fmt.Fprint(os.Stderr, "Backup-Passwort (Eingabe sichtbar – besser AUTOCERT_BACKUP_PASSWORD_FILE): ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("kein Passwort gelesen")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// backupRestore stellt einen Backup-Download (.acbk) in ein leeres Datenverzeichnis wieder her: SQLite-Zustand,
// Audit-Kette und Master-Key-Datei. Vorhandene Daten werden nie überschrieben – der Server muss dafür gestoppt sein.
func backupRestore(path, dataDir, password string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	b, err := acrypto.OpenPortableBackup(raw, password)
	if err != nil {
		return err
	}
	keyFile := envOr("AUTOCERT_MASTER_KEY_FILE", "./secrets/autocert_master_key")
	sqlitePath := envOr("AUTOCERT_SQLITE_PATH", filepath.Join(dataDir, "autocert.db"))
	for _, f := range []string{keyFile, sqlitePath, filepath.Join(dataDir, "autocert_state.json")} {
		if _, err := os.Stat(f); err == nil {
			return fmt.Errorf("%s existiert bereits – Server stoppen und das alte Datenverzeichnis wegsichern, dann erneut starten", f)
		}
	}
	var entries []audit.Entry
	if len(b.Audit) > 0 {
		if err := json.Unmarshal(b.Audit, &entries); err != nil {
			return fmt.Errorf("Audit-Kette nicht lesbar: %w", err)
		}
	}
	auditLog := audit.NewLogger("", "cef")
	if err := auditLog.Restore(entries); err != nil {
		return err
	}
	vault, err := acrypto.NewConfigurableEnvelopeVault(b.MasterKey, b.DBEncryption)
	if err != nil {
		return err
	}
	repo, err := store.NewRepository(vault, dataDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	backend, err := store.NewSQLiteBackend(ctx, sqlitePath)
	if err != nil {
		return err
	}
	defer backend.Close()
	if err := repo.AttachBackend(ctx, backend, "sqlite", auditLog); err != nil {
		return err
	}
	if err := repo.RestoreSnapshot(b.State); err != nil {
		return err
	}
	// Master-Key zuletzt: ohne ihn startet der Server nicht mit halb wiederhergestellten Daten.
	if err := os.MkdirAll(filepath.Dir(keyFile), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(b.MasterKey)+"\n"), 0o600); err != nil {
		return err
	}
	fmt.Printf("Wiederhergestellt: Stand vom %s (Version %s, %d Audit-Einträge) nach %s, Master-Key nach %s.\n",
		b.CreatedAt.Format(time.RFC3339), b.Version, len(entries), sqlitePath, keyFile)
	return nil
}
