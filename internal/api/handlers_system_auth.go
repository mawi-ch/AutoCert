package api

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
	"github.com/mawi-ch/AutoCert/internal/version"
)

// withSession prüft nur die gültige Anmeldung (unabhängig davon, ob bereits ein Mandant ausgewählt ist),
// ideal für /api/v1/auth/me, Passwortwechsel, TOTP-MFA und globale Systeminfos.
func (p *Platform) withSession(next func(http.ResponseWriter, *http.Request, *auth.SessionClaims)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hdr := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(hdr, "Bearer ") {
			writeError(w, http.StatusUnauthorized, "Nicht angemeldet (Bearer-Token fehlt)")
			return
		}
		claims, err := p.Auth.VerifyToken(strings.TrimPrefix(hdr, "Bearer "))
		if err != nil {
			writeError(w, http.StatusUnauthorized, "Sitzung abgelaufen – bitte erneut anmelden")
			return
		}
		next(w, r, claims)
	}
}

func (p *Platform) handleAuthMe(w http.ResponseWriter, _ *http.Request, claims *auth.SessionClaims) {
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "Benutzerkonto existiert nicht mehr")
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
		writeError(w, http.StatusBadRequest, "Ungültiges JSON-Format")
		return
	}
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil || u.AuthSource != "local" {
		writeError(w, http.StatusBadRequest, "Passwortänderung ist nur für lokale Konten möglich")
		return
	}
	if !acrypto.VerifyPassword(req.CurrentPassword, u.PasswordHash) {
		writeError(w, http.StatusUnauthorized, "Aktuelles Passwort ist falsch")
		return
	}
	newHash, err := acrypto.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	u.PasswordHash = newHash
	if err := p.Repo.SaveUser(store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}, u); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	p.Audit.Record(u.TenantID, claims.Username, r.RemoteAddr, "user.password_changed", "user", u.ID, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": "Passwort erfolgreich geändert"})
}

func (p *Platform) handleMFASetup(w http.ResponseWriter, _ *http.Request, claims *auth.SessionClaims) {
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil {
		writeError(w, http.StatusNotFound, "Benutzer nicht gefunden")
		return
	}
	secret, otpauthURI, err := auth.GenerateTOTPSecret("AutoCert", u.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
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
		writeError(w, http.StatusBadRequest, "Ungültige Anfrage")
		return
	}
	if !auth.VerifyTOTP(req.Secret, req.Code, time.Now()) {
		writeError(w, http.StatusBadRequest, "Der eingegebene 6-stellige Authenticator-Code ist ungültig")
		return
	}
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil {
		writeError(w, http.StatusNotFound, "Benutzer nicht gefunden")
		return
	}
	sealed, err := p.Auth.SealUserTOTPSecret(u, req.Secret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.TOTPSecretSealed = sealed
	u.TOTPEnabled = true
	if err := p.Repo.SaveUser(store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}, u); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	p.Audit.Record(u.TenantID, claims.Username, r.RemoteAddr, "user.mfa_enabled", "user", u.ID, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "totp_enabled": true})
}

func (p *Platform) handleMFADisable(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	var req struct {
		CurrentPassword string `json:"current_password"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req)
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil {
		writeError(w, http.StatusNotFound, "Benutzer nicht gefunden")
		return
	}
	if !acrypto.VerifyPassword(req.CurrentPassword, u.PasswordHash) {
		writeError(w, http.StatusUnauthorized, "Aktuelles Passwort zur MFA-Deaktivierung ist falsch")
		return
	}
	u.TOTPEnabled = false
	u.TOTPSecretSealed = nil
	if err := p.Repo.SaveUser(store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}, u); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	p.Audit.Record(u.TenantID, claims.Username, r.RemoteAddr, "user.mfa_disabled", "user", u.ID, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "totp_enabled": false})
}

func (p *Platform) handleSystemInfo(w http.ResponseWriter, _ *http.Request, claims *auth.SessionClaims) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version":               version.Version,
		"stage":                 version.Stage,
		"db_encryption_enabled": p.Vault.IsEncryptionEnabled(),
		"postgres_connected":    p.Repo.HasPostgres(),
		"is_superadmin":         claims.GlobalRole == "GlobalSuperAdmin",
		"listeners": map[string]string{
			"admin_https":      p.Cfg.AdminListenAddr,
			"enroll_acme_mtls": p.Cfg.EnrollListenAddr,
			"crl_ocsp_http":    p.Cfg.CRLListenAddr,
		},
	})
}

func (p *Platform) handleToggleDBEncryption(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if claims.GlobalRole != "GlobalSuperAdmin" {
		writeError(w, http.StatusForbidden, "Nur GlobalSuperAdmin darf die Datenbank-Feldverschlüsselung umschalten")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON-Format")
		return
	}

	super := store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}
	migratedCount, err := p.Repo.SetDatabaseEncryptionMode(super, req.Enabled)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	p.Audit.Record("", claims.Username, r.RemoteAddr, "system.db_encryption_toggled", "system", "postgres_encryption", map[string]any{
		"enabled":          req.Enabled,
		"migrated_secrets": migratedCount,
	})
	p.Repo.SyncAudit()

	writeJSON(w, http.StatusOK, map[string]any{
		"db_encryption_enabled": p.Vault.IsEncryptionEnabled(),
		"migrated_secrets":      migratedCount,
	})
}
