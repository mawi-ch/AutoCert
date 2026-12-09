package store

import (
	"slices"
	"strings"
	"time"

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/i18n"
)

func sealedBlobEqual(a, b *acrypto.SealedBlob) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Version == b.Version && a.Nonce == b.Nonce && a.Ciphertext == b.Ciphertext && a.Encoding == b.Encoding && a.Salt == b.Salt
}

var ErrLastSuperAdmin = i18n.New("msg.store.last_super_admin")

func (r *Repository) countActiveSuperAdminsLocked() int {
	n := 0
	for _, u := range r.state.Users {
		if !u.Disabled && u.GlobalRole == "GlobalSuperAdmin" {
			n++
		}
	}
	return n
}

func (r *Repository) SaveUser(scope AccessScope, u *User) error {
	if u.TenantID == "" && !scope.IsSuperAdmin {
		return ErrTenantAccessDenied
	}
	if u.TenantID != "" {
		if err := AssertScope(scope, u.TenantID); err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if u.ID == "" {
		for _, existing := range r.state.Users {
			if strings.EqualFold(existing.Username, u.Username) {
				return i18n.New("msg.store.username_exists")
			}
		}
		u.ID = NewUUID()
		u.CreatedAt = time.Now().UTC()
	} else if prev, exists := r.state.Users[u.ID]; exists {
		if !scope.IsSuperAdmin && (prev.TenantID == "" || prev.TenantID != scope.TenantID) {
			return ErrTenantAccessDenied
		}
		if !prev.Disabled && prev.GlobalRole == "GlobalSuperAdmin" && (u.Disabled || u.GlobalRole != "GlobalSuperAdmin") {
			if r.countActiveSuperAdminsLocked() <= 1 {
				return ErrLastSuperAdmin
			}
		}
		// Session invalidation: the token version is managed exclusively on the server.
		u.TokenVersion = prev.TokenVersion
		if prev.PasswordHash != u.PasswordHash || prev.GlobalRole != u.GlobalRole ||
			prev.TenantRole != u.TenantRole || prev.TenantID != u.TenantID ||
			prev.Disabled != u.Disabled || prev.TOTPEnabled != u.TOTPEnabled ||
			(prev.EntraOID != "" && prev.EntraOID != u.EntraOID) ||
			!sealedBlobEqual(prev.TOTPSecretSealed, u.TOTPSecretSealed) ||
			!slices.Equal(prev.RecoveryCodeHashes, u.RecoveryCodeHashes) {
			u.TokenVersion++
		}
	}
	cp := *u
	r.state.Users[u.ID] = &cp
	return r.persistLocked()
}

func (r *Repository) DeleteUser(scope AccessScope, userID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.state.Users[userID]
	if !ok {
		return i18n.New("msg.store.user_not_found")
	}
	if u.TenantID == "" && !scope.IsSuperAdmin {
		return ErrTenantAccessDenied
	}
	if u.TenantID != "" {
		if err := AssertScope(scope, u.TenantID); err != nil {
			return err
		}
	}
	if !u.Disabled && u.GlobalRole == "GlobalSuperAdmin" && r.countActiveSuperAdminsLocked() <= 1 {
		return ErrLastSuperAdmin
	}
	delete(r.state.Users, userID)
	return r.persistLocked()
}

func (r *Repository) GetUserByID(userID string) (*User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	u, ok := r.state.Users[userID]
	if !ok {
		return nil, i18n.New("msg.store.user_not_found")
	}
	cp := *u
	return &cp, nil
}

func (r *Repository) FindUserByUsername(username string) (*User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, u := range r.state.Users {
		if strings.EqualFold(u.Username, username) {
			cp := *u
			return &cp, nil
		}
	}
	return nil, i18n.New("msg.store.user_not_found")
}

func (r *Repository) FindUserByEntraOID(oid string) (*User, error) {
	oid = strings.TrimSpace(oid)
	if oid == "" {
		return nil, i18n.New("msg.store.user_not_found")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, u := range r.state.Users {
		if u.EntraOID != "" && strings.EqualFold(u.EntraOID, oid) {
			cp := *u
			return &cp, nil
		}
	}
	return nil, i18n.New("msg.store.user_not_found")
}

func (r *Repository) ListUsers(scope AccessScope) []*User {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*User, 0)
	for _, u := range r.state.Users {
		if scope.IsSuperAdmin || (u.TenantID != "" && u.TenantID == scope.TenantID) {
			cp := *u
			cp.PasswordHash = ""
			out = append(out, &cp)
		}
	}
	return out
}

// --- Certificate Authorities ---
