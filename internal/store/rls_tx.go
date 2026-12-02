package store

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

//go:embed migrations/001_initial_schema.sql
var InitialSchemaSQL string

// AccessScope definiert den verbindlichen Sicherheitskontext für jede Datenzugriffstransaktion.
type AccessScope struct {
	TenantID     string
	IsSuperAdmin bool
	Actor        string
}

var ErrTenantAccessDenied = i18n.New("msg.store.tenant_access_denied")

// ApplyPostgresMigrations führt das eingebettete PostgreSQL-17-Schema inkl. Row-Level Security aus.
func ApplyPostgresMigrations(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("datenbankverbindung ist nil")
	}
	_, err := db.ExecContext(ctx, InitialSchemaSQL)
	if err != nil {
		return fmt.Errorf("fehler beim Anwenden der PostgreSQL-RLS-Migration: %w", err)
	}
	return nil
}

// WithRLSTx kapselt eine PostgreSQL-Transaktion und erzwingt per SET LOCAL die Mandantentrennung (RLS)
// direkt auf Datenbankebene für sämtliche SQL-Abfragen innerhalb der Transaktion.
func WithRLSTx(ctx context.Context, db *sql.DB, scope AccessScope, fn func(tx *sql.Tx) error) error {
	if !scope.IsSuperAdmin && scope.TenantID == "" {
		return ErrTenantAccessDenied
	}

	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	superFlag := "false"
	if scope.IsSuperAdmin {
		superFlag = "true"
	}

	if _, err := tx.ExecContext(ctx, "SELECT set_config('app.is_superadmin', $1, true)", superFlag); err != nil {
		return fmt.Errorf("rls superadmin-kontext konnte nicht gesetzt werden: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "SELECT set_config('app.current_tenant_id', $1, true)", scope.TenantID); err != nil {
		return fmt.Errorf("rls tenant-kontext konnte nicht gesetzt werden: %w", err)
	}

	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// AssertScope prüft die Mandantenberechtigung identisch für In-Memory-/Snapshot-Zugriffe.
func AssertScope(scope AccessScope, resourceTenantID string) error {
	if scope.IsSuperAdmin {
		return nil
	}
	if scope.TenantID == "" || scope.TenantID != resourceTenantID {
		return ErrTenantAccessDenied
	}
	return nil
}
