package api

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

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
		// Not audited per request: unauthenticated clients could otherwise grow the audit log without limit.
		secs := p.Bruteforce.RetryAfter(ip, req.Username)
		if secs <= 0 {
			secs = 60
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		p.fail(w, r, http.StatusTooManyRequests, "msg.api.login_locked")
		return
	}

	claims, token, err := p.Auth.AuthenticatePassword(r.Context(), req.Username, req.Password, req.TOTPCode)
	if err != nil {
		locked := p.Bruteforce.RecordFailure(ip, req.Username)
		p.Audit.Record("", req.Username, ip, "auth.login_failed", "user", req.Username, map[string]string{"reason": err.Error()})
		if locked {
			p.Audit.Record("", req.Username, ip, "auth.blocked_bruteforce", "user", req.Username, nil)
		}
		p.failErr(w, r, http.StatusUnauthorized, err)
		return
	}
	p.Bruteforce.RecordSuccess(ip, req.Username)
	p.Audit.Record(claims.TenantID, claims.Username, ip, "auth.login_success", "user", claims.Subject, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "claims": claims})
}

// auditUnauthAllowed limits audit entries for failures that unauthenticated clients can trigger at will:
// per source address and kind only the first few per lockout window are recorded, so the audit log
// (kept in memory and rewritten on every save) cannot be grown without limit.
func (p *Platform) auditUnauthAllowed(kind, ip string) bool {
	key := "audit-" + kind + ":" + auth.SourceKey(ip)
	if p.Bruteforce.IsBlockedKeys(key) {
		return false
	}
	p.Bruteforce.RecordFailureKeys(key)
	return true
}

// verifyCurrentPassword checks the password for sensitive actions in an existing session and protects them against
// guessing (e.g. with a stolen token): after too many failed attempts the action is blocked
// (HTTP 429) without blocking the account's normal login. On false the function has already responded.
func (p *Platform) verifyCurrentPassword(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, u *store.User, password, failAction, failKey string) bool {
	ip := auth.ExtractRemoteIP(r).String()
	keys := auth.PasswordConfirmKeys(ip, u.ID)
	if p.Bruteforce.IsBlockedKeys(keys...) {
		// Not audited per request; the failure that starts the lock is audited below with locked=true.
		secs := p.Bruteforce.RetryAfterKeys(keys...)
		if secs <= 0 {
			secs = 60
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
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

// sessionTokenFields issues a fresh token for the current session after security-relevant account changes
// (the change invalidates all previous tokens of the user – including the one of the current session).
func (p *Platform) sessionTokenFields(old *auth.SessionClaims) map[string]any {
	_, tok, err := p.Auth.ReissueSession(old)
	if err != nil {
		return map[string]any{}
	}
	return map[string]any{"token": tok}
}

// handleRefresh extends an active session by the idle time, at most up to the absolute session limit.
func (p *Platform) handleRefresh(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	newClaims, tok, err := p.Auth.ReissueSession(claims)
	if err != nil {
		p.fail(w, r, http.StatusUnauthorized, "msg.api.session_expired_relogin")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "claims": newClaims})
}

// handleLogout revokes the current token on the server.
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
		"id":                  u.ID,
		"username":            u.Username,
		"email":               u.Email,
		"tenant_id":           u.TenantID,
		"global_role":         u.GlobalRole,
		"tenant_role":         u.TenantRole,
		"auth_source":         u.AuthSource,
		"totp_enabled":        u.TOTPEnabled,
		"recovery_codes_left": len(u.RecoveryCodeHashes),
		"restriction":         claims.Restriction, // "", "password_change" or "mfa_setup"
		"expires_at":          claims.ExpiresAt,
	})
}

// handleChangePassword changes the password of the signed-in local account (confirmation with the current password,
// password policy, no reuse). Clears an enforced password change.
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
	if req.NewPassword == req.CurrentPassword {
		p.fail(w, r, http.StatusBadRequest, "msg.auth.password_same")
		return
	}
	if err := acrypto.ValidatePassword(req.NewPassword, u.Username); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	newHash, err := acrypto.HashPassword(req.NewPassword)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	u.PasswordHash = newHash
	u.MustChangePassword = false
	if err := p.Repo.SaveUser(store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}, u); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.removeBootstrapPasswordFile(u)
	p.Audit.Record(u.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "user.password_changed", "user", u.ID, nil)
	p.Repo.SyncAudit()
	out := p.sessionTokenFields(claims)
	out["status"] = "ok"
	out["message"] = msg(r, "msg.api.password_changed")
	writeJSON(w, http.StatusOK, out)
}

// removeBootstrapPasswordFile deletes the file with the one-time password as soon as the bootstrap admin has changed it.
func (p *Platform) removeBootstrapPasswordFile(u *store.User) {
	if p.Cfg == nil || p.Cfg.DataDir == "" || !strings.EqualFold(u.Username, p.Cfg.BootstrapAdminUser) {
		return
	}
	_ = os.Remove(filepath.Join(p.Cfg.DataDir, "initial-admin-password.txt"))
}

// handleMFASetup creates a TOTP secret and keeps it pending on the server (confirmed via handleMFAEnable).
func (p *Platform) handleMFASetup(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil {
		p.fail(w, r, http.StatusNotFound, "msg.api.user_not_found")
		return
	}
	if u.TOTPEnabled {
		p.fail(w, r, http.StatusConflict, "msg.api.mfa_already_enabled")
		return
	}
	secret, otpauthURI, err := p.Auth.BeginTOTPSetup(u.ID, u.Username)
	if err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"secret":      secret,
		"otpauth_uri": otpauthURI,
	})
}

// handleMFAEnable confirms the setup with a valid code, enables MFA and returns the recovery codes
// once. The secret comes from the setup pending on the server, not from the client.
func (p *Platform) handleMFAEnable(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_request")
		return
	}
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil {
		p.fail(w, r, http.StatusNotFound, "msg.api.user_not_found")
		return
	}
	if u.TOTPEnabled {
		p.fail(w, r, http.StatusConflict, "msg.api.mfa_already_enabled")
		return
	}
	codes, err := p.Auth.CompleteTOTPSetup(u, req.Code)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(u.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "user.mfa_enabled", "user", u.ID, nil)
	p.Repo.SyncAudit()
	out := p.sessionTokenFields(claims)
	out["status"] = "ok"
	out["totp_enabled"] = true
	out["recovery_codes"] = codes
	writeJSON(w, http.StatusOK, out)
}

// handleMFARecoveryCodes creates new recovery codes (confirmed with the password); the old ones become invalid.
func (p *Platform) handleMFARecoveryCodes(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	var req struct {
		CurrentPassword string `json:"current_password"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req)
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil {
		p.fail(w, r, http.StatusNotFound, "msg.api.user_not_found")
		return
	}
	if !u.TOTPEnabled {
		p.fail(w, r, http.StatusBadRequest, "msg.auth.mfa_not_enabled")
		return
	}
	if !p.verifyCurrentPassword(w, r, claims, u, req.CurrentPassword, "user.recovery_codes_failed", "msg.api.current_password_wrong") {
		return
	}
	codes, err := p.Auth.RegenerateRecoveryCodes(u)
	if err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Audit.Record(u.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "user.recovery_codes_regenerated", "user", u.ID, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "recovery_codes": codes})
}

// handleMFADisable disables MFA (confirmed with the password). For administrator roles this can – depending on the policy –
// make MFA setup mandatory again.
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
	if err := p.Auth.DisableTOTP(u); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Audit.Record(u.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "user.mfa_disabled", "user", u.ID, nil)
	p.Repo.SyncAudit()
	out := p.sessionTokenFields(claims)
	out["status"] = "ok"
	out["totp_enabled"] = false
	writeJSON(w, http.StatusOK, out)
}
