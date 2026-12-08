package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	_ "modernc.org/sqlite"
)

// StateBackend abstrahiert die persistente Speicherung (heute nur SQLite).
// Ein weiteres Backend implementiert dieses Interface und wird in cmd/autocert-server/main.go per AttachBackend angehängt.
type StateBackend interface {
	LoadState(ctx context.Context) (rawState []byte, rawAudit []byte, encEnabled *bool, found bool, err error)
	SaveState(ctx context.Context, encryptionEnabled bool, state *persistedState, auditEntries []audit.Entry) error
	Close()
}

// SQLiteBackend speichert den AutoCert-Zustand und die SHA-256-Audit-Hashkette lokal in einer SQLite-WAL-Datei (ohne CGO).
type SQLiteBackend struct {
	db *sql.DB
}

func NewSQLiteBackend(ctx context.Context, dbPath string) (*SQLiteBackend, error) {
	if dbPath == "" {
		return nil, errors.New("SQLite-Pfad darf nicht leer sein")
	}
	if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("SQLite-Verzeichnis erstellen fehlgeschlagen: %w", err)
		}
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("SQLite öffnen fehlgeschlagen: %w", err)
	}
	// Einzelner Writer verhindert SQLITE_BUSY bei gleichzeitigen API-Schreibvorgängen
	db.SetMaxOpenConns(1)

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("SQLite Ping fehlgeschlagen: %w", err)
	}

	pragmas := []string{
		`PRAGMA journal_mode=WAL;`,
		`PRAGMA synchronous=NORMAL;`,
		`PRAGMA busy_timeout=5000;`,
		`PRAGMA foreign_keys=ON;`,
	}
	for _, p := range pragmas {
		if _, err := db.ExecContext(ctx, p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("SQLite PRAGMA (%s) fehlgeschlagen: %w", p, err)
		}
	}

	initSQL := `
CREATE TABLE IF NOT EXISTS autocert_system_store (
    store_key          TEXT PRIMARY KEY,
    encryption_enabled INTEGER NOT NULL DEFAULT 1,
    state_json         TEXT NOT NULL,
    audit_json         TEXT NOT NULL DEFAULT '[]',
    updated_at         TEXT NOT NULL
);`
	if _, err := db.ExecContext(ctx, initSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("SQLite-Schema initialisieren fehlgeschlagen: %w", err)
	}
	return &SQLiteBackend{db: db}, nil
}

func (s *SQLiteBackend) Close() {
	if s != nil && s.db != nil {
		_ = s.db.Close()
	}
}

func (s *SQLiteBackend) LoadState(ctx context.Context) (rawState []byte, rawAudit []byte, encEnabled *bool, found bool, err error) {
	var isEncInt int
	var stateStr, auditStr string
	err = s.db.QueryRowContext(ctx, `
		SELECT encryption_enabled, state_json, audit_json
		FROM autocert_system_store
		WHERE store_key = 'primary'
	`).Scan(&isEncInt, &stateStr, &auditStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, nil, false, nil
		}
		return nil, nil, nil, false, fmt.Errorf("fehler beim Laden aus SQLite: %w", err)
	}
	isEnc := isEncInt != 0
	return []byte(stateStr), []byte(auditStr), &isEnc, true, nil
}

func (s *SQLiteBackend) SaveState(ctx context.Context, encryptionEnabled bool, state *persistedState, auditEntries []audit.Entry) error {
	stateBytes, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if auditEntries == nil {
		auditEntries = make([]audit.Entry, 0)
	}
	auditBytes, err := json.Marshal(auditEntries)
	if err != nil {
		return err
	}
	encInt := 0
	if encryptionEnabled {
		encInt = 1
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO autocert_system_store (store_key, encryption_enabled, state_json, audit_json, updated_at)
		VALUES ('primary', ?, ?, ?, ?)
		ON CONFLICT (store_key) DO UPDATE SET
			encryption_enabled = excluded.encryption_enabled,
			state_json = excluded.state_json,
			audit_json = excluded.audit_json,
			updated_at = excluded.updated_at
	`, encInt, string(stateBytes), string(auditBytes), now)
	return err
}
