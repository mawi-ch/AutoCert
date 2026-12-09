package store

import (
	"github.com/mawi-ch/AutoCert/internal/i18n"
)

// AccessScope defines the binding security context for every data access transaction.
type AccessScope struct {
	TenantID     string
	IsSuperAdmin bool
	Actor        string
}

var ErrTenantAccessDenied = i18n.New("msg.store.tenant_access_denied")

// AssertScope checks the tenant permission for every access to the state.
func AssertScope(scope AccessScope, resourceTenantID string) error {
	if scope.IsSuperAdmin {
		return nil
	}
	if scope.TenantID == "" || scope.TenantID != resourceTenantID {
		return ErrTenantAccessDenied
	}
	return nil
}
