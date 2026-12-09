package auth

import (
	"errors"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/store"
)

const pendingTOTPTTL = 10 * time.Minute

type pendingTOTP struct {
	secret  string
	expires time.Time
}

// BeginTOTPSetup creates a new TOTP secret and keeps it pending on the server. The secret is only adopted after
// confirmation with a valid code – so the client cannot supply its own (weak) secret.
func (m *Manager) BeginTOTPSetup(userID, username string) (secret, otpauthURI string, err error) {
	secret, uri, err := GenerateTOTPSecret("AutoCert", username)
	if err != nil {
		return "", "", err
	}
	m.pendingMu.Lock()
	defer m.pendingMu.Unlock()
	now := time.Now()
	for id, p := range m.pending { // clean up expired entries
		if now.After(p.expires) {
			delete(m.pending, id)
		}
	}
	m.pending[userID] = pendingTOTP{secret: secret, expires: now.Add(pendingTOTPTTL)}
	return secret, uri, nil
}

// CompleteTOTPSetup confirms the setup, enables MFA and creates new recovery codes (plain text, once).
func (m *Manager) CompleteTOTPSetup(u *store.User, code string) ([]string, error) {
	m.pendingMu.Lock()
	p, ok := m.pending[u.ID]
	m.pendingMu.Unlock()
	if !ok || time.Now().After(p.expires) {
		return nil, i18n.New("msg.auth.mfa_setup_expired")
	}
	step, valid := VerifyTOTPStep(p.secret, code, time.Now())
	if !valid {
		return nil, i18n.New("msg.api.totp_invalid")
	}
	sealed, err := m.SealUserTOTPSecret(u, p.secret)
	if err != nil {
		return nil, err
	}
	plain, hashes, err := GenerateRecoveryCodes()
	if err != nil {
		return nil, err
	}
	u.TOTPSecretSealed = sealed
	u.TOTPEnabled = true
	u.TOTPLastStep = step
	u.RecoveryCodeHashes = hashes
	if err := m.repo.SaveUser(store.AccessScope{IsSuperAdmin: true, Actor: u.Username}, u); err != nil {
		return nil, err
	}
	m.pendingMu.Lock()
	delete(m.pending, u.ID)
	m.pendingMu.Unlock()
	return plain, nil
}

// RegenerateRecoveryCodes replaces the existing recovery codes (old ones become invalid).
func (m *Manager) RegenerateRecoveryCodes(u *store.User) ([]string, error) {
	if !u.TOTPEnabled {
		return nil, errors.New("mfa nicht aktiv")
	}
	plain, hashes, err := GenerateRecoveryCodes()
	if err != nil {
		return nil, err
	}
	u.RecoveryCodeHashes = hashes
	if err := m.repo.SaveUser(store.AccessScope{IsSuperAdmin: true, Actor: u.Username}, u); err != nil {
		return nil, err
	}
	return plain, nil
}

// DisableTOTP turns MFA off and deletes the secret and the recovery codes.
func (m *Manager) DisableTOTP(u *store.User) error {
	u.TOTPEnabled = false
	u.TOTPSecretSealed = nil
	u.RecoveryCodeHashes = nil
	u.TOTPLastStep = 0
	return m.repo.SaveUser(store.AccessScope{IsSuperAdmin: true, Actor: u.Username}, u)
}

// RestrictedPathAllowed lists the only endpoints a restricted account (enforced password change or
// MFA setup) may call.
func RestrictedPathAllowed(method, path string) bool {
	path = strings.TrimSuffix(path, "/")
	switch path {
	case "/api/v1/auth/me", "/api/v1/auth/refresh", "/api/v1/auth/logout":
		return true
	case "/api/v1/auth/change-password", "/api/v1/auth/mfa/setup", "/api/v1/auth/mfa/enable":
		return method == "POST"
	}
	return false
}
