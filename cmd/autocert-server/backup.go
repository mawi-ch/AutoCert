package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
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
	_ = os.MkdirAll(cfg.BackupDir, 0o700)
	ticker := time.NewTicker(time.Duration(cfg.BackupScheduleHours) * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			raw, err := repo.ExportSnapshot()
			if err != nil {
				continue
			}
			bDEK, err := vault.GenerateTenantDEK("system-backup")
			if err != nil {
				continue
			}
			sealed, err := vault.SealTenantSecret("system-backup", bDEK, "snapshot", time.Now().UTC().Format("20060102"), raw)
			if err != nil {
				continue
			}
			fname := filepath.Join(cfg.BackupDir, fmt.Sprintf("autocert_backup_%s.enc", time.Now().UTC().Format("20060102_150405")))
			content := fmt.Sprintf(`{"dek":%q,"ciphertext":%q,"nonce":%q}`, bDEK.Ciphertext, sealed.Ciphertext, sealed.Nonce)
			if wErr := os.WriteFile(fname, []byte(content), 0o600); wErr == nil {
				auditLog.Record("", "system-backup", "127.0.0.1", "backup.created", "backup", fname, nil)
				repo.SyncAudit()
			}
		}
	}
}
