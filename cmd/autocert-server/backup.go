package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/config"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func runEncryptedBackupLoop(ctx context.Context, cfg *config.ServerConfig, vault *acrypto.EnvelopeVault, repo *store.Repository, auditLog *audit.Logger) {
	if cfg.BackupDir == "" || cfg.BackupScheduleHours <= 0 {
		return
	}
	if err := os.MkdirAll(cfg.BackupDir, 0o700); err != nil {
		log.Printf("Backup: Verzeichnis %s nicht nutzbar: %v", cfg.BackupDir, err)
		return
	}
	ticker := time.NewTicker(time.Duration(cfg.BackupScheduleHours) * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			fname, err := createBackup(cfg.BackupDir, vault, repo)
			if err != nil {
				log.Printf("Backup FEHLGESCHLAGEN: %v", err)
				auditLog.Record("", "system-backup", "127.0.0.1", "backup.failed", "backup", "", map[string]string{"error": err.Error()})
				repo.SyncAudit()
				continue
			}
			auditLog.Record("", "system-backup", "127.0.0.1", "backup.created", "backup", fname, nil)
			repo.SyncAudit()
			if n := pruneBackups(cfg.BackupDir, cfg.BackupRetentionDays, time.Now()); n > 0 {
				log.Printf("Backup: %d abgelaufene Datei(en) gelöscht (Aufbewahrung %d Tage)", n, cfg.BackupRetentionDays)
			}
		}
	}
}

// createBackup atomically writes a snapshot that is always AES-256-GCM encrypted and verifies it afterwards by decrypting it.
func createBackup(dir string, vault *acrypto.EnvelopeVault, repo *store.Repository) (string, error) {
	raw, err := repo.ExportSnapshot()
	if err != nil {
		return "", fmt.Errorf("Snapshot: %w", err)
	}
	content, err := vault.SealBackup(raw)
	if err != nil {
		return "", fmt.Errorf("Verschlüsselung: %w", err)
	}
	fname := filepath.Join(dir, fmt.Sprintf("autocert_backup_%s.enc", time.Now().UTC().Format("20060102_150405")))
	tmp := fname + ".tmp"
	if err := os.WriteFile(tmp, content, 0o600); err != nil {
		return "", err
	}
	back, err := os.ReadFile(tmp)
	if err == nil {
		_, err = vault.OpenBackup(back)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("Verifikation: %w", err)
	}
	if err := os.Rename(tmp, fname); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return fname, nil
}

// pruneBackups deletes backups older than the retention period (0 = keep forever).
func pruneBackups(dir string, retentionDays int, now time.Time) int {
	if retentionDays <= 0 {
		return 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	cutoff := now.Add(-time.Duration(retentionDays) * 24 * time.Hour)
	removed := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, "autocert_backup_") || !(strings.HasSuffix(name, ".enc") || strings.HasSuffix(name, ".tmp")) {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.ModTime().Before(cutoff) {
			continue
		}
		if os.Remove(filepath.Join(dir, name)) == nil {
			removed++
		}
	}
	return removed
}

// deriveAuditMACKey derives the key for the audit HMACs from the master key (own domain, no key reuse).
func deriveAuditMACKey(masterKEK []byte) []byte {
	m := hmac.New(sha256.New, masterKEK)
	m.Write([]byte("autocert-audit-chain-mac:v1"))
	return m.Sum(nil)
}
