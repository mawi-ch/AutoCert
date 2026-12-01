package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mawi-ch/AutoCert/internal/audit"
)

// PostgresBackend verbindet das AutoCert-Repository und das SHA-256-Audit-Log dauerhaft mit PostgreSQL 17.
type PostgresBackend struct {
	pool *pgxpool.Pool
}

// NewPostgresBackend öffnet den pgx-Connection-Pool und legt alle erforderlichen System- und RLS-Tabellen an.
func NewPostgresBackend(ctx context.Context, databaseURL string) (*PostgresBackend, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("ungültige AUTOCERT_DATABASE_URL: %w", err)
	}
	cfg.MaxConns = 12
	cfg.MinConns = 1

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("verbindung zu PostgreSQL fehlgeschlagen: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("PostgreSQL nicht erreichbar: %w", err)
	}

	// Basis-RLS-Schema sowie transaktionale System-/State-Tabellen sicherstellen
	_, _ = pool.Exec(ctx, InitialSchemaSQL)
	initStoreSQL := `
CREATE TABLE IF NOT EXISTS autocert_system_store (
    store_key           TEXT PRIMARY KEY,
    encryption_enabled  BOOLEAN NOT NULL DEFAULT TRUE,
    state_json          JSONB NOT NULL,
    audit_json          TEXT NOT NULL DEFAULT '[]',
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE autocert_system_store ALTER COLUMN audit_json TYPE TEXT USING audit_json::text;`
	if _, err := pool.Exec(ctx, initStoreSQL); err != nil {
		pool.Close()
		return nil, fmt.Errorf("initialisierung von autocert_system_store fehlgeschlagen: %w", err)
	}

	return &PostgresBackend{pool: pool}, nil
}

func (p *PostgresBackend) Close() {
	if p != nil && p.pool != nil {
		p.pool.Close()
	}
}

// LoadState lädt den persistierten Domänenzustand, den Verschlüsselungsmodus und die Audit-Hashkette aus PostgreSQL.
func (p *PostgresBackend) LoadState(ctx context.Context) (rawState []byte, rawAudit []byte, encEnabled *bool, found bool, err error) {
	var isEnc bool
	var stateStr, auditStr string
	err = p.pool.QueryRow(ctx, `
		SELECT encryption_enabled, state_json::text, audit_json::text
		FROM autocert_system_store
		WHERE store_key = 'primary'
	`).Scan(&isEnc, &stateStr, &auditStr)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, nil, false, nil
		}
		return nil, nil, nil, false, fmt.Errorf("fehler beim Laden aus PostgreSQL: %w", err)
	}
	return []byte(stateStr), []byte(auditStr), &isEnc, true, nil
}

// SaveState speichert Zustand, Mandanten-Spiegelung (RLS `tenants`-Tabelle) und Audit-Kette atomar in PostgreSQL 17.
func (p *PostgresBackend) SaveState(ctx context.Context, encryptionEnabled bool, state *persistedState, auditEntries []audit.Entry) error {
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

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, "SELECT set_config('app.is_superadmin', 'true', true)"); err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO autocert_system_store (store_key, encryption_enabled, state_json, audit_json, updated_at)
		VALUES ('primary', $1, $2::jsonb, $3, NOW())
		ON CONFLICT (store_key) DO UPDATE SET
			encryption_enabled = EXCLUDED.encryption_enabled,
			state_json         = EXCLUDED.state_json,
			audit_json         = EXCLUDED.audit_json,
			updated_at         = NOW()
	`, encryptionEnabled, string(stateBytes), string(auditBytes)); err != nil {
		return err
	}

	// Spiegle alle Mandanten inkl. aktuellem DEK (v=1 verschlüsselt oder v=0 Klartext) direkt in die relationale `tenants`-Tabelle!
	for _, t := range state.Tenants {
		dekJSON, _ := json.Marshal(t.WrappedDEK)
		allowlist := t.IPAllowlist
		if allowlist == nil {
			allowlist = []string{}
		}
		_, _ = tx.Exec(ctx, `
			INSERT INTO tenants (id, slug, name, contact_email, wrapped_dek, agent_update_policy, ip_allowlist, active, created_at, updated_at)
			VALUES ($1::uuid, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, NOW())
			ON CONFLICT (id) DO UPDATE SET
				name                = EXCLUDED.name,
				contact_email       = EXCLUDED.contact_email,
				wrapped_dek         = EXCLUDED.wrapped_dek,
				agent_update_policy = EXCLUDED.agent_update_policy,
				ip_allowlist        = EXCLUDED.ip_allowlist,
				active              = EXCLUDED.active,
				updated_at          = NOW()
		`, t.ID, t.Slug, t.Name, t.ContactEmail, string(dekJSON), t.AgentUpdatePolicy, allowlist, t.Active, t.CreatedAt)
	}

	return tx.Commit(ctx)
}
