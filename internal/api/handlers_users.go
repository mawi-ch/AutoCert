package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func sanitizeUser(u *store.User) *store.User {
	cp := *u
	cp.PasswordHash = ""
	cp.TOTPSecretSealed = nil
	cp.RecoveryCodeHashes = nil
	cp.TOTPLastStep = 0
	return &cp
}

func (p *Platform) handleListUsers(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	users := p.Repo.ListUsers(scope)
	out := make([]*store.User, 0, len(users))
	for _, u := range users {
		out = append(out, sanitizeUser(u))
	}
	writeJSON(w, http.StatusOK, out)
}

func (p *Platform) handleCreateUser(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Username   string `json:"username"`
		Email      string `json:"email"`
		Password   string `json:"password"`
		GlobalRole string `json:"global_role"`
		TenantID   string `json:"tenant_id"`
		TenantRole string `json:"tenant_role"`
		Disabled   bool   `json:"disabled"`
		AuthSource string `json:"auth_source"` // local (default), ad_ldaps, entra_oidc – SSO accounts without a password, user name = UPN
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	if req.AuthSource == "" {
		req.AuthSource = "local"
	}
	sso := req.AuthSource != "local"
	if sso && req.AuthSource != "ad_ldaps" && req.AuthSource != "entra_oidc" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_request")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.TrimSpace(req.Email)
	req.GlobalRole = strings.TrimSpace(req.GlobalRole)
	req.TenantID = strings.TrimSpace(req.TenantID)
	req.TenantRole = strings.TrimSpace(req.TenantRole)

	if req.Username == "" || (!sso && len(req.Password) < 10) {
		p.fail(w, r, http.StatusBadRequest, "msg.api.user_credentials_required")
		return
	}
	if err := acrypto.ValidatePassword(req.Password, req.Username); !sso && err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	if !scope.IsSuperAdmin {
		if req.GlobalRole != "" {
			p.fail(w, r, http.StatusForbidden, "msg.api.global_roles_superadmin_only")
			return
		}
		req.TenantID = scope.TenantID
	}
	if req.GlobalRole == "" && req.TenantID == "" {
		req.TenantID = scope.TenantID
	}
	if req.GlobalRole == "" && req.TenantRole == "" {
		req.TenantRole = "TenantAuditor"
	}

	var hash string
	if !sso {
		h, err := acrypto.HashPassword(req.Password)
		if err != nil {
			p.failErr(w, r, http.StatusInternalServerError, err)
			return
		}
		hash = h
	}
	u := &store.User{
		Username:     req.Username,
		Email:        req.Email,
		PasswordHash: hash,
		// Passwords set by the administrator are known to the admin: the user must change them at the first login.
		MustChangePassword: !sso,
		GlobalRole:         req.GlobalRole,
		TenantID:           req.TenantID,
		TenantRole:         req.TenantRole,
		AuthSource:         req.AuthSource,
		Disabled:           req.Disabled,
	}
	if err := p.Repo.SaveUser(scope, u); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(req.TenantID, claims.Username, r.RemoteAddr, "user.created", "user", u.ID, map[string]any{
		"username":    u.Username,
		"global_role": u.GlobalRole,
		"tenant_role": u.TenantRole,
	})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusCreated, sanitizeUser(u))
}

func (p *Platform) handleUpdateUser(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	id := r.PathValue("id")
	u, err := p.Repo.GetUserByID(id)
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	if !scope.IsSuperAdmin && (u.TenantID == "" || u.TenantID != scope.TenantID) {
		p.fail(w, r, http.StatusForbidden, "msg.api.forbidden")
		return
	}
	if !scope.IsSuperAdmin && u.GlobalRole != "" {
		p.fail(w, r, http.StatusForbidden, "msg.api.global_admin_edit_forbidden")
		return
	}

	var req struct {
		Email      *string `json:"email"`
		Password   string  `json:"password"`
		GlobalRole *string `json:"global_role"`
		TenantID   *string `json:"tenant_id"`
		TenantRole *string `json:"tenant_role"`
		Disabled   *bool   `json:"disabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}

	if req.Email != nil {
		u.Email = strings.TrimSpace(*req.Email)
	}
	if req.Password != "" {
		if err := acrypto.ValidatePassword(req.Password, u.Username); err != nil {
			p.failErr(w, r, http.StatusBadRequest, err)
			return
		}
		hash, hErr := acrypto.HashPassword(req.Password)
		if hErr != nil {
			p.failErr(w, r, http.StatusInternalServerError, hErr)
			return
		}
		u.PasswordHash = hash
		u.MustChangePassword = true // Admin reset: the user must set their own password at the next login
	}
	if req.GlobalRole != nil {
		if !scope.IsSuperAdmin && strings.TrimSpace(*req.GlobalRole) != "" {
			p.fail(w, r, http.StatusForbidden, "msg.api.global_roles_superadmin_only")
			return
		}
		u.GlobalRole = strings.TrimSpace(*req.GlobalRole)
	}
	if req.TenantID != nil && scope.IsSuperAdmin {
		u.TenantID = strings.TrimSpace(*req.TenantID)
	}
	if req.TenantRole != nil {
		u.TenantRole = strings.TrimSpace(*req.TenantRole)
	}
	if req.Disabled != nil {
		u.Disabled = *req.Disabled
	}

	if err := p.Repo.SaveUser(scope, u); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrLastSuperAdmin) {
			status = http.StatusConflict
		}
		p.failErr(w, r, status, err)
		return
	}
	p.Audit.Record(u.TenantID, claims.Username, r.RemoteAddr, "user.updated", "user", u.ID, map[string]any{
		"username":    u.Username,
		"global_role": u.GlobalRole,
		"tenant_role": u.TenantRole,
		"disabled":    u.Disabled,
	})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, sanitizeUser(u))
}

func (p *Platform) handleDeleteUser(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	id := r.PathValue("id")
	if claims.Subject == id {
		p.fail(w, r, http.StatusConflict, "msg.api.cannot_delete_self")
		return
	}
	if err := p.Repo.DeleteUser(scope, id); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrLastSuperAdmin) {
			status = http.StatusConflict
		}
		p.failErr(w, r, status, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "user.deleted", "user", id, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
