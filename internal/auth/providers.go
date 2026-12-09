package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"

	"github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// Permission definiert granulare Berechtigungen im Multi-Tenant-RBAC-Modell.
type Permission string

const (
	PermManageTenants Permission = "tenants:manage"
	PermReadAll       Permission = "global:read"
	PermManageUsers   Permission = "users:manage"
	PermManagePKI     Permission = "pki:manage"
	PermIssueCert     Permission = "certs:issue"
	PermRevokeCert    Permission = "certs:revoke"
	PermDeployTarget  Permission = "targets:deploy"
	PermReadTenant    Permission = "tenant:read"
	PermVerifyAudit   Permission = "audit:verify"
	// PermExportKey allows exporting private keys (PEM bundle / PFX). Deliberately separate from PermIssueCert:
	// whoever may issue or deploy certificates does not need to be able to download the keys.
	PermExportKey Permission = "certs:export_key"
	// PermProbe allows active TLS checks of arbitrary hosts by the server (network access from the server's point of view).
	PermProbe Permission = "monitoring:probe"
)

// IsGlobal reports whether the session has a cross-tenant (MSP) role.
func (c *SessionClaims) IsGlobal() bool {
	return c != nil && (c.GlobalRole == "GlobalSuperAdmin" || c.GlobalRole == "GlobalAuditor")
}

// SessionClaims contains the cryptographically signed session and tenant information.
type SessionClaims struct {
	Subject    string `json:"sub"`
	Username   string `json:"usr"`
	TenantID   string `json:"tid,omitempty"`
	GlobalRole string `json:"grole,omitempty"`
	TenantRole string `json:"trole,omitempty"`
	AuthSource string `json:"src"`
	IssuedAt   int64  `json:"iat"`
	ExpiresAt  int64  `json:"exp"` // idle expiry: short, extended by refresh on activity
	// JTI uniquely identifies the session (logout revocation list).
	JTI string `json:"jti,omitempty"`
	// Ver must match the current User.TokenVersion – otherwise the session was invalidated on the server.
	Ver int `json:"ver"`
	// SessionExp is the absolute maximum lifetime of the session; refresh does not extend it.
	SessionExp int64 `json:"sexp,omitempty"`
	// Restriction is not part of the token but derived from the account on every check:
	// "password_change" (password change enforced) or "mfa_setup" (MFA setup enforced for admins).
	Restriction string `json:"-"`
}

const (
	// SessionIdleTTL: validity of a single token (inactivity timeout).
	SessionIdleTTL = 30 * time.Minute
	// SessionMaxTTL: absolute upper limit of a session, even with continuous activity.
	SessionMaxTTL = 8 * time.Hour
)

// HasPermission checks whether the session may perform a given action in the target tenant.
func (c *SessionClaims) HasPermission(targetTenantID string, perm Permission) bool {
	if c == nil || time.Now().Unix() >= c.ExpiresAt {
		return false
	}
	if c.GlobalRole == "GlobalSuperAdmin" {
		return true
	}
	if c.GlobalRole == "GlobalAuditor" {
		return perm == PermReadAll || perm == PermReadTenant || perm == PermVerifyAudit
	}
	if targetTenantID == "" || c.TenantID != targetTenantID {
		return false
	}
	switch c.TenantRole {
	case "TenantAdmin":
		return perm != PermManageTenants && perm != PermReadAll
	case "PKIOperator":
		return perm == PermManagePKI || perm == PermIssueCert || perm == PermRevokeCert || perm == PermReadTenant ||
			perm == PermExportKey || perm == PermProbe
	case "DeployOperator":
		// May deploy (the key goes directly to the target system), but not download the key.
		return perm == PermIssueCert || perm == PermDeployTarget || perm == PermReadTenant || perm == PermProbe
	case "TenantAuditor":
		return perm == PermReadTenant || perm == PermVerifyAudit
	default:
		return false
	}
}

// Scope converts SessionClaims into a binding tenant AccessScope.
func (c *SessionClaims) Scope(requestedTenantID string) store.AccessScope {
	isSuper := c.GlobalRole == "GlobalSuperAdmin"
	effectiveTenant := c.TenantID
	if (isSuper || c.GlobalRole == "GlobalAuditor") && requestedTenantID != "" {
		effectiveTenant = requestedTenantID
	}
	return store.AccessScope{
		TenantID:     effectiveTenant,
		IsSuperAdmin: isSuper,
		Actor:        c.Username,
	}
}

// Manager handles local sign-in (Argon2id + TOTP), Active Directory (LDAPS),
// Microsoft Entra ID (OIDC/PKCE) and signed session and CLI tokens.
type Manager struct {
	signingSecret []byte
	repo          *store.Repository
	vault         *crypto.EnvelopeVault

	revMu   sync.Mutex
	revoked map[string]int64 // JTI -> expiry time of the token (Unix); only relevant until then

	loginMu         sync.Mutex // serializes TOTP/recovery checks including saving (replay protection)
	pendingMu       sync.Mutex
	pending         map[string]pendingTOTP // userID -> not yet confirmed TOTP secret
	requireAdminMFA bool

	entraOnce sync.Once
	entraSt   *entraState
}

func NewManager(masterKey []byte, repo *store.Repository, vault *crypto.EnvelopeVault) *Manager {
	mac := hmac.New(sha256.New, masterKey)
	mac.Write([]byte("autocert-session-signing-key-v1"))
	return &Manager{
		signingSecret: mac.Sum(nil),
		repo:          repo,
		vault:         vault,
		revoked:       make(map[string]int64),
		pending:       make(map[string]pendingTOTP),
	}
}

// RevokeSession revokes the session (JTI) until its token expires (logout).
// Note: the revocation list is in memory; after a server restart unrevoked tokens remain valid for
// at most SessionIdleTTL. User.TokenVersion serves "sign out everywhere".
func (m *Manager) RevokeSession(c *SessionClaims) {
	if c == nil || c.JTI == "" {
		return
	}
	m.revMu.Lock()
	defer m.revMu.Unlock()
	now := time.Now().Unix()
	for jti, exp := range m.revoked {
		if exp <= now {
			delete(m.revoked, jti)
		}
	}
	m.revoked[c.JTI] = c.ExpiresAt
}

func (m *Manager) isRevoked(jti string) bool {
	if jti == "" {
		return false
	}
	m.revMu.Lock()
	defer m.revMu.Unlock()
	exp, ok := m.revoked[jti]
	return ok && exp > time.Now().Unix()
}

// ReissueSession issues a fresh token for an already verified session (refresh or after a
// password/MFA change). The absolute session limit (sexp) stays unchanged.
func (m *Manager) ReissueSession(old *SessionClaims) (*SessionClaims, string, error) {
	u, err := m.repo.GetUserByID(old.Subject)
	if err != nil || u.Disabled {
		return nil, "", i18n.New("msg.auth.session_invalid")
	}
	return m.issueSessionUntil(u, old.SessionExp)
}

var (
	dummyHashOnce sync.Once
	dummyHash     string
)

// dummyPasswordHash returns a valid Argon2id hash that unknown users are checked against.
func dummyPasswordHash() string {
	dummyHashOnce.Do(func() {
		raw := make([]byte, 16)
		_, _ = rand.Read(raw)
		dummyHash, _ = crypto.HashPassword(base64.RawURLEncoding.EncodeToString(raw))
	})
	return dummyHash
}

// AuthenticateLocal checks the user name, the Argon2id password and (if enabled) the TOTP second factor.
func (m *Manager) AuthenticateLocal(username, password, totpCode string) (*SessionClaims, string, error) {
	u, err := m.repo.FindUserByUsername(username)
	if err != nil || u.Disabled || u.AuthSource != "local" {
		// Same computation time as for an existing account: prevents user enumeration via timing.
		crypto.VerifyPassword(password, dummyPasswordHash())
		return nil, "", i18n.New("msg.auth.invalid_credentials")
	}
	if !crypto.VerifyPassword(password, u.PasswordHash) {
		return nil, "", i18n.New("msg.auth.invalid_credentials")
	}
	if u.TOTPEnabled {
		fresh, err := m.verifySecondFactor(u, totpCode)
		if err != nil {
			return nil, "", err
		}
		u = fresh
	}
	return m.issueSessionUntil(u, 0)
}

// verifySecondFactor checks a TOTP code or recovery code. Fail-closed: if MFA is active but the secret
// is not readable, the sign-in is rejected. A TOTP time step is only accepted once (replay protection),
// recovery codes are one-time codes. Checking and saving run under a mutex so that two parallel
// sign-ins cannot both consume the same code.
func (m *Manager) verifySecondFactor(stale *store.User, code string) (*store.User, error) {
	m.loginMu.Lock()
	defer m.loginMu.Unlock()
	u, err := m.repo.GetUserByID(stale.ID) // aktuellen Stand (TOTPLastStep, Codes) lesen
	if err != nil || u.TOTPSecretSealed == nil {
		return nil, i18n.New("msg.auth.mfa_check_failed")
	}
	code = strings.TrimSpace(code)
	scope := store.AccessScope{IsSuperAdmin: true, Actor: "auth"}
	if LooksLikeRecoveryCode(code) {
		rest, ok := ConsumeRecoveryCode(code, u.RecoveryCodeHashes)
		if !ok {
			return nil, i18n.New("msg.auth.mfa_code_invalid")
		}
		u.RecoveryCodeHashes = rest
		if err := m.repo.SaveUser(scope, u); err != nil {
			return nil, i18n.New("msg.auth.mfa_check_failed")
		}
		return u, nil
	}
	secret, err := m.openUserTOTPSecret(u)
	if err != nil {
		return nil, i18n.New("msg.auth.mfa_check_failed")
	}
	step, ok := VerifyTOTPStep(secret, code, time.Now())
	if !ok || step <= u.TOTPLastStep {
		return nil, i18n.New("msg.auth.mfa_code_invalid")
	}
	u.TOTPLastStep = step
	if err := m.repo.SaveUser(scope, u); err != nil {
		return nil, i18n.New("msg.auth.mfa_check_failed")
	}
	return u, nil
}

// SetRequireAdminMFA enforces MFA setup for administrator roles (global and TenantAdmin) with a local account.
func (m *Manager) SetRequireAdminMFA(v bool) { m.requireAdminMFA = v }

// restrictionFor derives the access restriction of an account (empty = unrestricted).
func (m *Manager) restrictionFor(u *store.User) string {
	if u.AuthSource == "entra_oidc" { // MFA is provided by the identity provider
		return ""
	}
	if u.AuthSource == "local" && u.MustChangePassword {
		return "password_change"
	}
	isAdmin := u.GlobalRole == "GlobalSuperAdmin" || u.TenantRole == "TenantAdmin"
	if m.requireAdminMFA && isAdmin && !u.TOTPEnabled {
		return "mfa_setup"
	}
	return ""
}

// AuthenticateADLDAPS performs a direct TLS 1.2/1.3 protected LDAP simple bind against a
// Windows Active Directory domain controller (port 636).
func (m *Manager) AuthenticateADLDAPS(ctx context.Context, ldapsHostPort, userUPN, password string, tlsCfg *tls.Config) error {
	if userUPN == "" || password == "" {
		return i18n.New("msg.auth.ad_empty_credentials")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if d, ok := ctx.Deadline(); ok {
		dialer.Deadline = d
	}
	if tlsCfg == nil {
		host, _, _ := net.SplitHostPort(ldapsHostPort)
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	}
	conn, err := tls.DialWithDialer(dialer, "tcp", ldapsHostPort, tlsCfg)
	if err != nil {
		return fmt.Errorf("LDAPS-Verbindung zu %s fehlgeschlagen: %w", ldapsHostPort, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	bindReq := buildLDAPSimpleBindPacket(1, userUPN, password)
	if _, err := conn.Write(bindReq); err != nil {
		return err
	}
	var resp []byte
	buf := make([]byte, 1024)
	for {
		if n, ok := ldapMessageLen(resp); ok {
			resp = resp[:n]
			break
		}
		if len(resp) > 64*1024 {
			return i18n.New("msg.auth.ad_rejected")
		}
		n, err := conn.Read(buf)
		if n > 0 {
			resp = append(resp, buf[:n]...)
		}
		if err != nil {
			if _, ok := ldapMessageLen(resp); ok {
				continue
			}
			return err
		}
	}
	if !isLDAPBindSuccess(resp, 1) {
		return i18n.New("msg.auth.ad_rejected")
	}
	return nil
}

// SignToken signs SessionClaims as a compact HMAC-SHA256 token.
func (m *Manager) SignToken(claims *SessionClaims) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	sig := crypto.ComputeHMACSHA256(m.signingSecret, []byte(encoded))
	return encoded + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyToken verifies signature and expiry of a bearer token in constant time.
func (m *Manager) VerifyToken(token string) (*SessionClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, i18n.New("msg.auth.token_format_invalid")
	}
	expectedSig := crypto.ComputeHMACSHA256(m.signingSecret, []byte(parts[0]))
	gotSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(expectedSig, gotSig) {
		return nil, i18n.New("msg.auth.token_signature_invalid")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	var claims SessionClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	if now >= claims.ExpiresAt || (claims.SessionExp > 0 && now >= claims.SessionExp) {
		return nil, i18n.New("msg.auth.session_expired")
	}
	if m.isRevoked(claims.JTI) {
		return nil, i18n.New("msg.auth.session_logged_out")
	}
	// Server-side validity check: the account must exist, be active and the token version must match.
	// That way deletion, locking, role/tenant changes, password and MFA changes take effect immediately.
	if m.repo != nil {
		u, uErr := m.repo.GetUserByID(claims.Subject)
		if uErr != nil || u.Disabled || u.TokenVersion != claims.Ver {
			return nil, i18n.New("msg.auth.session_revoked")
		}
		claims.Restriction = m.restrictionFor(u)
	}
	return &claims, nil
}

// issueSessionUntil creates a short-lived token. sessionExp == 0 starts a new session (max. SessionMaxTTL),
// otherwise the absolute limit of the existing session is kept.
func (m *Manager) issueSessionUntil(u *store.User, sessionExp int64) (*SessionClaims, string, error) {
	now := time.Now().UTC()
	if sessionExp == 0 {
		sessionExp = now.Add(SessionMaxTTL).Unix()
	}
	exp := now.Add(SessionIdleTTL).Unix()
	if sessionExp < exp {
		exp = sessionExp
	}
	if exp <= now.Unix() {
		return nil, "", i18n.New("msg.auth.session_expired")
	}
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return nil, "", err
	}
	claims := &SessionClaims{
		Subject:    u.ID,
		Username:   u.Username,
		TenantID:   u.TenantID,
		GlobalRole: u.GlobalRole,
		TenantRole: u.TenantRole,
		AuthSource: u.AuthSource,
		IssuedAt:   now.Unix(),
		ExpiresAt:  exp,
		JTI:        base64.RawURLEncoding.EncodeToString(jti),
		Ver:        u.TokenVersion,
		SessionExp: sessionExp,
	}
	tok, err := m.SignToken(claims)
	return claims, tok, err
}

// SealUserTOTPSecret stores the TOTP secret of a user (global or tenant-bound) in the vault.
func (m *Manager) SealUserTOTPSecret(u *store.User, rawSecret string) (*crypto.SealedBlob, error) {
	if u.TenantID == "" {
		gDEK, err := m.vault.WrapTenantDEK("global-users", m.signingSecret)
		if err != nil {
			return nil, err
		}
		return m.vault.SealTenantSecret("global-users", gDEK, "user_totp", u.ID, []byte(rawSecret))
	}
	tenant, err := m.repo.GetTenant(store.AccessScope{IsSuperAdmin: true}, u.TenantID)
	if err != nil {
		return nil, err
	}
	return m.vault.SealTenantSecret(u.TenantID, tenant.WrappedDEK, "user_totp", u.ID, []byte(rawSecret))
}

func (m *Manager) openUserTOTPSecret(u *store.User) (string, error) {
	if u.TenantID == "" {
		gDEK, err := m.vault.WrapTenantDEK("global-users", m.signingSecret)
		if err != nil {
			return "", err
		}
		plain, err := m.vault.OpenTenantSecret("global-users", gDEK, "user_totp", u.ID, u.TOTPSecretSealed)
		if err != nil {
			return "", err
		}
		defer crypto.ZeroBytes(plain)
		return string(plain), nil
	}
	tenant, err := m.repo.GetTenant(store.AccessScope{IsSuperAdmin: true}, u.TenantID)
	if err != nil {
		return "", err
	}
	plain, err := m.vault.OpenTenantSecret(u.TenantID, tenant.WrappedDEK, "user_totp", u.ID, u.TOTPSecretSealed)
	if err != nil {
		return "", err
	}
	defer crypto.ZeroBytes(plain)
	return string(plain), nil
}
