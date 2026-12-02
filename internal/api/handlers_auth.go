package api

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func (p *Platform) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := auth.ExtractRemoteIP(r).String()
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_request")
		return
	}
	if p.Bruteforce.IsBlocked(ip, req.Username) {
		p.Audit.Record("", req.Username, ip, "auth.blocked_bruteforce", "user", req.Username, nil)
		p.fail(w, r, http.StatusTooManyRequests, "msg.api.login_locked")
		return
	}

	claims, token, err := p.Auth.AuthenticateLocal(req.Username, req.Password, req.TOTPCode)
	if err != nil {
		p.Bruteforce.RecordFailure(ip, req.Username)
		p.Audit.Record("", req.Username, ip, "auth.login_failed", "user", req.Username, map[string]string{"reason": err.Error()})
		p.failErr(w, r, http.StatusUnauthorized, err)
		return
	}
	p.Bruteforce.RecordSuccess(ip, req.Username)
	p.Audit.Record(claims.TenantID, claims.Username, ip, "auth.login_success", "user", claims.Subject, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "claims": claims})
}

// verifyCurrentPassword prüft das Passwort für sensible Aktionen in einer bestehenden Sitzung und schützt sie vor
// Durchprobieren (z. B. mit einem gestohlenen Token): nach zu vielen Fehlversuchen wird die Aktion gesperrt
// (HTTP 429), ohne das normale Login des Kontos zu blockieren. Bei false hat die Funktion bereits geantwortet.
func (p *Platform) verifyCurrentPassword(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, u *store.User, password, failAction, failKey string) bool {
	ip := auth.ExtractRemoteIP(r).String()
	keys := auth.PasswordConfirmKeys(ip, u.ID)
	if p.Bruteforce.IsBlockedKeys(keys...) {
		p.Audit.Record(u.TenantID, claims.Username, ip, "auth.blocked_bruteforce", "user", u.ID, map[string]string{"scope": "password_confirm"})
		p.fail(w, r, http.StatusTooManyRequests, "msg.api.action_locked")
		return false
	}
	if !acrypto.VerifyPassword(password, u.PasswordHash) {
		locked := p.Bruteforce.RecordFailureKeys(keys...)
		p.Audit.Record(u.TenantID, claims.Username, ip, failAction, "user", u.ID, map[string]bool{"locked": locked})
		p.Repo.SyncAudit()
		p.fail(w, r, http.StatusUnauthorized, failKey)
		return false
	}
	p.Bruteforce.ResetKeys(keys...)
	return true
}

// sessionTokenFields stellt nach sicherheitsrelevanten Kontoänderungen ein frisches Token für die aktuelle Sitzung aus
// (die Änderung entwertet alle bisherigen Tokens des Benutzers – auch das der aktuellen Sitzung).
func (p *Platform) sessionTokenFields(old *auth.SessionClaims) map[string]any {
	_, tok, err := p.Auth.ReissueSession(old)
	if err != nil {
		return map[string]any{}
	}
	return map[string]any{"token": tok}
}

// handleRefresh verlängert eine aktive Sitzung um die Idle-Zeit, höchstens bis zur absoluten Sitzungsgrenze.
func (p *Platform) handleRefresh(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	newClaims, tok, err := p.Auth.ReissueSession(claims)
	if err != nil {
		p.fail(w, r, http.StatusUnauthorized, "msg.api.session_expired_relogin")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "claims": newClaims})
}

// handleLogout sperrt das aktuelle Token serverseitig.
func (p *Platform) handleLogout(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	p.Auth.RevokeSession(claims)
	p.Audit.Record(claims.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "auth.logout", "user", claims.Subject, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (p *Platform) handleAuthMe(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil {
		p.fail(w, r, http.StatusUnauthorized, "msg.api.account_gone")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":           u.ID,
		"username":     u.Username,
		"email":        u.Email,
		"tenant_id":    u.TenantID,
		"global_role":  u.GlobalRole,
		"tenant_role":  u.TenantRole,
		"auth_source":  u.AuthSource,
		"totp_enabled": u.TOTPEnabled,
		"expires_at":   claims.ExpiresAt,
	})
}

func (p *Platform) handleChangePassword(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil || u.AuthSource != "local" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.password_change_local_only")
		return
	}
	if !p.verifyCurrentPassword(w, r, claims, u, req.CurrentPassword, "user.password_change_failed", "msg.api.current_password_wrong") {
		return
	}
	newHash, err := acrypto.HashPassword(req.NewPassword)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	u.PasswordHash = newHash
	if err := p.Repo.SaveUser(store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}, u); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Audit.Record(u.TenantID, claims.Username, r.RemoteAddr, "user.password_changed", "user", u.ID, nil)
	p.Repo.SyncAudit()
	out := p.sessionTokenFields(claims)
	out["status"] = "ok"
	out["message"] = msg(r, "msg.api.password_changed")
	writeJSON(w, http.StatusOK, out)
}

func (p *Platform) handleMFASetup(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil {
		p.fail(w, r, http.StatusNotFound, "msg.api.user_not_found")
		return
	}
	secret, otpauthURI, err := auth.GenerateTOTPSecret("AutoCert", u.Username)
	if err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"secret":      secret,
		"otpauth_uri": otpauthURI,
	})
}

func (p *Platform) handleMFAEnable(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	var req struct {
		Secret string `json:"secret"`
		Code   string `json:"code"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_request")
		return
	}
	if !auth.VerifyTOTP(req.Secret, req.Code, time.Now()) {
		p.fail(w, r, http.StatusBadRequest, "msg.api.totp_invalid")
		return
	}
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil {
		p.fail(w, r, http.StatusNotFound, "msg.api.user_not_found")
		return
	}
	sealed, err := p.Auth.SealUserTOTPSecret(u, req.Secret)
	if err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	u.TOTPSecretSealed = sealed
	u.TOTPEnabled = true
	if err := p.Repo.SaveUser(store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}, u); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Audit.Record(u.TenantID, claims.Username, r.RemoteAddr, "user.mfa_enabled", "user", u.ID, nil)
	p.Repo.SyncAudit()
	out := p.sessionTokenFields(claims)
	out["status"] = "ok"
	out["totp_enabled"] = true
	writeJSON(w, http.StatusOK, out)
}

func (p *Platform) handleMFADisable(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	var req struct {
		CurrentPassword string `json:"current_password"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req)
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil {
		p.fail(w, r, http.StatusNotFound, "msg.api.user_not_found")
		return
	}
	if !p.verifyCurrentPassword(w, r, claims, u, req.CurrentPassword, "user.mfa_disable_failed", "msg.api.mfa_disable_password_wrong") {
		return
	}
	u.TOTPEnabled = false
	u.TOTPSecretSealed = nil
	if err := p.Repo.SaveUser(store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}, u); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Audit.Record(u.TenantID, claims.Username, r.RemoteAddr, "user.mfa_disabled", "user", u.ID, nil)
	p.Repo.SyncAudit()
	out := p.sessionTokenFields(claims)
	out["status"] = "ok"
	out["totp_enabled"] = false
	writeJSON(w, http.StatusOK, out)
}
