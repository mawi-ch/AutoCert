package store

import (
	"bytes"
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

// StateBackend abstracts persistent storage (currently SQLite only).
// Another backend implements this interface and is attached in cmd/autocert-server/main.go via AttachBackend.
type StateBackend interface {
	LoadState(ctx context.Context) (rawState []byte, rawAudit []byte, encEnabled *bool, found bool, err error)
	SaveState(ctx context.Context, encryptionEnabled bool, state *persistedState, newAudit []audit.Entry, replaceAudit bool) error
	Close()
}

// SQLiteBackend stores the AutoCert state and the SHA-256 audit hash chain locally in an SQLite WAL file (without CGO).
type SQLiteBackend struct {
	db *sql.DB
}

func NewSQLiteBackend(ctx context.Context, dbPath string) (*SQLiteBackend, error) {
	if dbPath == "" {
		return nil, errors.New("SQLite path must not be empty")
	}
	if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("creating the SQLite directory failed: %w", err)
		}
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("opening SQLite failed: %w", err)
	}
	// a single writer prevents SQLITE_BUSY on concurrent API writes
	db.SetMaxOpenConns(1)

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("SQLite ping failed: %w", err)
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
			return nil, fmt.Errorf("SQLite PRAGMA (%s) failed: %w", p, err)
		}
	}

	initSQL := `
CREATE TABLE IF NOT EXISTS autocert_system_store (
    store_key          TEXT PRIMARY KEY,
    encryption_enabled INTEGER NOT NULL DEFAULT 1,
    state_json         TEXT NOT NULL,
    audit_json         TEXT NOT NULL DEFAULT '[]',
    updated_at         TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS autocert_audit (
    seq        INTEGER PRIMARY KEY,
    entry_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS autocert_cert_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id  TEXT NOT NULL,
    lineage_id TEXT NOT NULL,
    event_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS autocert_cert_events_lineage ON autocert_cert_events (tenant_id, lineage_id, id);`
	if _, err := db.ExecContext(ctx, initSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initializing the SQLite schema failed: %w", err)
	}
	return &SQLiteBackend{db: db}, nil
}

func (s *SQLiteBackend) Close() {
	if s != nil && s.db != nil {
		_ = s.db.Close()
	}
}

// LoadState returns the state and the audit chain (as a JSON array). Audit entries from the former
// audit_json column are moved into autocert_audit once; the column is only cleared after the copy.
func (s *SQLiteBackend) LoadState(ctx context.Context) (rawState []byte, rawAudit []byte, encEnabled *bool, found bool, err error) {
	var isEncInt int
	var stateStr, legacyAudit string
	err = s.db.QueryRowContext(ctx, `
		SELECT encryption_enabled, state_json, audit_json
		FROM autocert_system_store
		WHERE store_key = 'primary'
	`).Scan(&isEncInt, &stateStr, &legacyAudit)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, nil, false, nil
		}
		return nil, nil, nil, false, fmt.Errorf("error loading from SQLite: %w", err)
	}
	if legacyAudit != "" && legacyAudit != "[]" {
		var entries []audit.Entry
		if jErr := json.Unmarshal([]byte(legacyAudit), &entries); jErr != nil {
			// Not convertible: keep the column untouched as evidence and hand it over as is.
			isEnc := isEncInt != 0
			return []byte(stateStr), []byte(legacyAudit), &isEnc, true, nil
		}
		if err := s.withTx(ctx, func(tx *sql.Tx) error {
			if err := insertAudit(ctx, tx, entries); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `UPDATE autocert_system_store SET audit_json = '[]' WHERE store_key = 'primary'`)
			return err
		}); err != nil {
			return nil, nil, nil, false, fmt.Errorf("moving the audit chain into its own table failed: %w", err)
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT entry_json FROM autocert_audit ORDER BY seq`)
	if err != nil {
		return nil, nil, nil, false, fmt.Errorf("error loading the audit chain from SQLite: %w", err)
	}
	defer rows.Close()
	var buf bytes.Buffer
	buf.WriteByte('[')
	for n := 0; rows.Next(); n++ {
		var e string
		if err := rows.Scan(&e); err != nil {
			return nil, nil, nil, false, err
		}
		if n > 0 {
			buf.WriteByte(',')
		}
		buf.WriteString(e)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, nil, false, err
	}
	buf.WriteByte(']')
	isEnc := isEncInt != 0
	return []byte(stateStr), buf.Bytes(), &isEnc, true, nil
}

// SaveState writes the state and appends newAudit to the audit table in one transaction.
// replaceAudit first removes all stored audit entries (after a MAC rekey or a restore).
func (s *SQLiteBackend) SaveState(ctx context.Context, encryptionEnabled bool, state *persistedState, newAudit []audit.Entry, replaceAudit bool) error {
	stateBytes, err := json.Marshal(state)
	if err != nil {
		return err
	}
	encInt := 0
	if encryptionEnabled {
		encInt = 1
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO autocert_system_store (store_key, encryption_enabled, state_json, updated_at)
			VALUES ('primary', ?, ?, ?)
			ON CONFLICT (store_key) DO UPDATE SET
				encryption_enabled = excluded.encryption_enabled,
				state_json = excluded.state_json,
				updated_at = excluded.updated_at
		`, encInt, string(stateBytes), now); err != nil {
			return err
		}
		if replaceAudit {
			if _, err := tx.ExecContext(ctx, `DELETE FROM autocert_audit`); err != nil {
				return err
			}
		}
		return insertAudit(ctx, tx, newAudit)
	})
}

// AppendCertEvent stores a timeline event and drops the oldest beyond certEventsPerLineage.
func (s *SQLiteBackend) AppendCertEvent(ctx context.Context, tenantID, lineageID string, ev CertEvent) error {
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO autocert_cert_events (tenant_id, lineage_id, event_json) VALUES (?, ?, ?)`,
			tenantID, lineageID, string(b)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
			DELETE FROM autocert_cert_events WHERE tenant_id = ? AND lineage_id = ? AND id <= (
				SELECT id FROM autocert_cert_events WHERE tenant_id = ? AND lineage_id = ? ORDER BY id DESC LIMIT 1 OFFSET ?)`,
			tenantID, lineageID, tenantID, lineageID, certEventsPerLineage)
		return err
	})
}

// ExportCertEvents returns all timeline events, oldest first.
func (s *SQLiteBackend) ExportCertEvents(ctx context.Context) ([]StoredCertEvent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT tenant_id, lineage_id, event_json FROM autocert_cert_events ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StoredCertEvent{}
	for rows.Next() {
		var ev StoredCertEvent
		var raw string
		if err := rows.Scan(&ev.TenantID, &ev.LineageID, &raw); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(raw), &ev.CertEvent) == nil {
			out = append(out, ev)
		}
	}
	return out, rows.Err()
}

// ListCertEvents returns up to limit events of a lineage, newest first.
func (s *SQLiteBackend) ListCertEvents(ctx context.Context, tenantID, lineageID string, limit int) ([]CertEvent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT event_json FROM autocert_cert_events WHERE tenant_id = ? AND lineage_id = ? ORDER BY id DESC LIMIT ?`,
		tenantID, lineageID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CertEvent{}
	for rows.Next() {
		var raw string
		var ev CertEvent
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(raw), &ev) == nil {
			out = append(out, ev)
		}
	}
	return out, rows.Err()
}

func (s *SQLiteBackend) withTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func insertAudit(ctx context.Context, tx *sql.Tx, entries []audit.Entry) error {
	if len(entries) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO autocert_audit (seq, entry_json) VALUES (?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, e := range entries {
		b, err := json.Marshal(e)
		if err != nil {
			return err
		}
		if _, err := stmt.ExecContext(ctx, e.Seq, string(b)); err != nil {
			return err
		}
	}
	return nil
}
