package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/config"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// rotateKEK performs an offline stop-the-world master KEK rotation over the SQLite database
// and writes the newly generated master KEK atomically to keyFile (keeping a 0600 backup of the old key).
func rotateKEK(args []string) error {
	fs := flag.NewFlagSet("rotate-kek", flag.ContinueOnError)
	dataDir := fs.String("data-dir", envOr("AUTOCERT_DATA_DIR", "./data"), "AutoCert data directory containing autocert.db")
	keyFile := fs.String("key-file", envOr("AUTOCERT_MASTER_KEY_FILE", "./secrets/autocert_master_key"), "Path to master key file")
	sqliteFlag := fs.String("sqlite-path", envOr("AUTOCERT_SQLITE_PATH", ""), "Optional explicit SQLite database path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return rotateKEKWithPaths(*dataDir, *keyFile, *sqliteFlag)
}

func rotateKEKWithPaths(dataDir, keyFile, sqlitePath string) error {
	if sqlitePath == "" {
		sqlitePath = filepath.Join(dataDir, "autocert.db")
	}
	if _, err := os.Stat(sqlitePath); err != nil {
		return fmt.Errorf("SQLite database %s not found: %w", sqlitePath, err)
	}
	oldKEK, err := config.LoadOrInitMasterKey(keyFile, false)
	if err != nil {
		return fmt.Errorf("loading current master key %s: %w", keyFile, err)
	}
	defer acrypto.ZeroBytes(oldKEK)

	newKEK := make([]byte, acrypto.KeySize)
	if _, err := rand.Read(newKEK); err != nil {
		return err
	}
	defer acrypto.ZeroBytes(newKEK)

	vault, err := acrypto.NewConfigurableEnvelopeVault(oldKEK, true)
	if err != nil {
		return err
	}
	repo, err := store.NewRepository(vault, dataDir)
	if err != nil {
		return err
	}
	auditLog := audit.NewLogger("", "cef")
	auditLog.SetMACKey(audit.DeriveAuditMACKey(oldKEK))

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
	if errMsg := repo.AuditIntegrityError(); errMsg != "" {
		return errors.New("refusing KEK rotation: existing audit chain failed verification: " + errMsg)
	}

	// Keep a 0600 backup of the previous master KEK next to keyFile until the operator removes it.
	backupKeyPath := fmt.Sprintf("%s.bak.%d", keyFile, time.Now().UTC().Unix())
	oldRaw, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	if err := os.WriteFile(backupKeyPath, oldRaw, 0o600); err != nil {
		return fmt.Errorf("writing backup of previous key: %w", err)
	}

	count, err := repo.RotateMasterKEK(store.AccessScope{IsSuperAdmin: true, Actor: "cli-rotate-kek"}, newKEK, auditLog)
	if err != nil {
		return fmt.Errorf("master KEK rotation failed (previous key intact at %s): %w", keyFile, err)
	}

	tmpKey := keyFile + ".tmp"
	if err := os.WriteFile(tmpKey, []byte(hex.EncodeToString(newKEK)+"\n"), 0o600); err != nil {
		return fmt.Errorf("DB rotated, but writing new master key file failed (old key backed up at %s): %w", backupKeyPath, err)
	}
	if err := os.Rename(tmpKey, keyFile); err != nil {
		return fmt.Errorf("DB rotated, but replacing master key file failed (temp key at %s): %w", tmpKey, err)
	}

	fmt.Printf("OK: Master KEK rotated (%d DEKs/global secrets re-wrapped, audit chain re-signed).\nPrevious key backed up at %s (delete once verified).\n",
		count, backupKeyPath)
	return nil
}
