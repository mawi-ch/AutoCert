package store

import (
	"github.com/mawi-ch/AutoCert/internal/i18n"
)

// AccessScope definiert den verbindlichen Sicherheitskontext für jede Datenzugriffstransaktion.
type AccessScope struct {
	TenantID     string
	IsSuperAdmin bool
	Actor        string
}

var ErrTenantAccessDenied = i18n.New("msg.store.tenant_access_denied")

// AssertScope prüft die Mandantenberechtigung für jeden Zugriff auf den Zustand.
func AssertScope(scope AccessScope, resourceTenantID string) error {
	if scope.IsSuperAdmin {
		return nil
	}
	if scope.TenantID == "" || scope.TenantID != resourceTenantID {
		return ErrTenantAccessDenied
	}
	return nil
}
