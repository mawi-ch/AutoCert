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
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON-Format")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.TrimSpace(req.Email)
	req.GlobalRole = strings.TrimSpace(req.GlobalRole)
	req.TenantID = strings.TrimSpace(req.TenantID)
	req.TenantRole = strings.TrimSpace(req.TenantRole)

	if req.Username == "" || len(req.Password) < 10 {
		writeError(w, http.StatusBadRequest, "Benutzername und Passwort (min. 10 Zeichen) erforderlich")
		return
	}
	if !scope.IsSuperAdmin {
		if req.GlobalRole != "" {
			writeError(w, http.StatusForbidden, "Nur GlobalSuperAdmin darf globale Rollen vergeben")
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

	hash, err := acrypto.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	u := &store.User{
		Username:     req.Username,
		Email:        req.Email,
		PasswordHash: hash,
		GlobalRole:   req.GlobalRole,
		TenantID:     req.TenantID,
		TenantRole:   req.TenantRole,
		AuthSource:   "local",
		Disabled:     req.Disabled,
	}
	if err := p.Repo.SaveUser(scope, u); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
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
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if !scope.IsSuperAdmin && u.GlobalRole != "" {
		writeError(w, http.StatusForbidden, "Globale Admins können nur durch einen GlobalSuperAdmin bearbeitet werden")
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
		writeError(w, http.StatusBadRequest, "Ungültiges JSON-Format")
		return
	}

	if req.Email != nil {
		u.Email = strings.TrimSpace(*req.Email)
	}
	if req.Password != "" {
		if len(req.Password) < 10 {
			writeError(w, http.StatusBadRequest, "Neues Passwort muss mindestens 10 Zeichen haben")
			return
		}
		hash, hErr := acrypto.HashPassword(req.Password)
		if hErr != nil {
			writeError(w, http.StatusInternalServerError, hErr.Error())
			return
		}
		u.PasswordHash = hash
	}
	if req.GlobalRole != nil {
		if !scope.IsSuperAdmin && strings.TrimSpace(*req.GlobalRole) != "" {
			writeError(w, http.StatusForbidden, "Nur GlobalSuperAdmin darf globale Rollen zuweisen")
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
		writeError(w, status, err.Error())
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
		writeError(w, http.StatusConflict, "Du kannst deinen eigenen aktuell angemeldeten Benutzer nicht löschen")
		return
	}
	if err := p.Repo.DeleteUser(scope, id); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrLastSuperAdmin) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "user.deleted", "user", id, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
