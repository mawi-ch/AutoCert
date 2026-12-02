package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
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
	// PermExportKey erlaubt den Export privater Schlüssel (PEM-Bundle / PFX). Bewusst getrennt von PermIssueCert:
	// Wer Zertifikate ausstellen oder ausrollen darf, muss die Schlüssel nicht herunterladen können.
	PermExportKey Permission = "certs:export_key"
	// PermProbe erlaubt aktive TLS-Prüfungen beliebiger Hosts durch den Server (Netzwerkzugriff aus Serversicht).
	PermProbe Permission = "monitoring:probe"
)

// IsGlobal meldet, ob die Sitzung eine mandantenübergreifende (MSP-)Rolle hat.
func (c *SessionClaims) IsGlobal() bool {
	return c != nil && (c.GlobalRole == "GlobalSuperAdmin" || c.GlobalRole == "GlobalAuditor")
}

// SessionClaims enthält die kryptografisch signierten Sitzungs- und Mandanteninformationen.
type SessionClaims struct {
	Subject    string `json:"sub"`
	Username   string `json:"usr"`
	TenantID   string `json:"tid,omitempty"`
	GlobalRole string `json:"grole,omitempty"`
	TenantRole string `json:"trole,omitempty"`
	AuthSource string `json:"src"`
	IssuedAt   int64  `json:"iat"`
	ExpiresAt  int64  `json:"exp"` // Idle-Ablauf: kurz, wird bei Aktivität per Refresh verlängert
	// JTI identifiziert die Sitzung eindeutig (Logout-Sperrliste).
	JTI string `json:"jti,omitempty"`
	// Ver muss der aktuellen User.TokenVersion entsprechen – sonst wurde die Sitzung serverseitig entwertet.
	Ver int `json:"ver"`
	// SessionExp ist die absolute Maximaldauer der Sitzung; Refresh verlängert sie nicht.
	SessionExp int64 `json:"sexp,omitempty"`
	// Restriction ist nicht Teil des Tokens, sondern wird bei jeder Prüfung aus dem Konto abgeleitet:
	// "password_change" (Passwortwechsel erzwungen) oder "mfa_setup" (MFA-Einrichtung für Admins erzwungen).
	Restriction string `json:"-"`
}

const (
	// SessionIdleTTL: Gültigkeit eines einzelnen Tokens (Inaktivitäts-Timeout).
	SessionIdleTTL = 30 * time.Minute
	// SessionMaxTTL: absolute Obergrenze einer Sitzung, auch bei durchgehender Aktivität.
	SessionMaxTTL = 8 * time.Hour
)

// HasPermission prüft, ob die Sitzung eine bestimmte Aktion im Zielmandanten ausführen darf.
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
		// Darf ausrollen (der Key geht dabei direkt ans Zielsystem), aber den Schlüssel nicht herunterladen.
		return perm == PermIssueCert || perm == PermDeployTarget || perm == PermReadTenant || perm == PermProbe
	case "TenantAuditor":
		return perm == PermReadTenant || perm == PermVerifyAudit
	default:
		return false
	}
}

// Scope wandelt SessionClaims in einen verbindlichen Datenbank-RLS-AccessScope um.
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

// Manager verwaltet lokale Anmeldung (Argon2id + TOTP), Active Directory (LDAPS),
// Microsoft Entra ID (OIDC/PKCE) sowie signierte Sitzungs- und CLI-Tokens.
type Manager struct {
	signingSecret []byte
	repo          *store.Repository
	vault         *crypto.EnvelopeVault

	revMu   sync.Mutex
	revoked map[string]int64 // JTI -> Ablaufzeit des Tokens (Unix); nur bis dahin relevant

	loginMu         sync.Mutex // serialisiert TOTP-/Recovery-Prüfung samt Speichern (Replay-Schutz)
	pendingMu       sync.Mutex
	pending         map[string]pendingTOTP // userID -> noch nicht bestätigtes TOTP-Geheimnis
	requireAdminMFA bool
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

// RevokeSession sperrt die Sitzung (JTI) bis zum Ablauf ihres Tokens (Logout).
// Hinweis: Die Sperrliste liegt im Speicher; nach einem Server-Neustart gelten ungesperrte Tokens
// höchstens noch SessionIdleTTL. Für "überall abmelden" dient die User.TokenVersion.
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

// ReissueSession stellt für eine bereits geprüfte Sitzung ein frisches Token aus (Refresh bzw. nach
// Passwort-/MFA-Änderung). Die absolute Sitzungsobergrenze (sexp) bleibt unverändert.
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

// dummyPasswordHash liefert einen gültigen Argon2id-Hash, gegen den bei unbekannten Benutzern geprüft wird.
func dummyPasswordHash() string {
	dummyHashOnce.Do(func() {
		raw := make([]byte, 16)
		_, _ = rand.Read(raw)
		dummyHash, _ = crypto.HashPassword(base64.RawURLEncoding.EncodeToString(raw))
	})
	return dummyHash
}

// AuthenticateLocal prüft Benutzername, Argon2id-Passwort und (falls aktiviert) den TOTP-Zweitfaktor.
func (m *Manager) AuthenticateLocal(username, password, totpCode string) (*SessionClaims, string, error) {
	u, err := m.repo.FindUserByUsername(username)
	if err != nil || u.Disabled || u.AuthSource != "local" {
		// Gleiche Rechenzeit wie bei einem existierenden Konto: verhindert User-Enumeration per Timing.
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

// verifySecondFactor prüft TOTP-Code oder Wiederherstellungscode. Fail-closed: ist MFA aktiv, aber das Geheimnis
// nicht lesbar, wird die Anmeldung abgelehnt. Ein TOTP-Zeitschritt wird nur einmal akzeptiert (Replay-Schutz),
// Wiederherstellungscodes sind Einmalcodes. Prüfung und Speichern laufen unter einem Mutex, damit zwei parallele
// Anmeldungen denselben Code nicht beide verbrauchen können.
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

// SetRequireAdminMFA erzwingt für Administratorrollen (global sowie TenantAdmin) mit lokalem Konto die MFA-Einrichtung.
func (m *Manager) SetRequireAdminMFA(v bool) { m.requireAdminMFA = v }

// restrictionFor leitet die Zugriffsbeschränkung eines Kontos ab (leer = uneingeschränkt).
func (m *Manager) restrictionFor(u *store.User) string {
	if u.AuthSource != "local" {
		return ""
	}
	if u.MustChangePassword {
		return "password_change"
	}
	isAdmin := u.GlobalRole == "GlobalSuperAdmin" || u.TenantRole == "TenantAdmin"
	if m.requireAdminMFA && isAdmin && !u.TOTPEnabled {
		return "mfa_setup"
	}
	return ""
}

// AuthenticateADLDAPS führt einen direkten TLS-1.2/1.3-geschützten LDAP-Simple-Bind gegen einen
// Windows Active Directory Domain Controller (Port 636) durch.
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
	resp := make([]byte, 512)
	n, err := conn.Read(resp)
	if err != nil {
		return err
	}
	if !isLDAPBindSuccess(resp[:n]) {
		return i18n.New("msg.auth.ad_rejected")
	}
	return nil
}

// EntraOIDCConfig beschreibt die Microsoft Entra ID OpenID Connect Parameter (inkl. PKCE S256).
type EntraOIDCConfig struct {
	EntraTenantID string `json:"entra_tenant_id"`
	ClientID      string `json:"client_id"`
	RedirectURL   string `json:"redirect_url"`
}

// BuildEntraAuthURL erzeugt die Microsoft Entra ID OIDC Authorization URL mit PKCE (S256).
func BuildEntraAuthURL(cfg EntraOIDCConfig) (authURL, state, codeVerifier string, err error) {
	verifierBytes := make([]byte, 32)
	stateBytes := make([]byte, 16)
	if _, err := rand.Read(verifierBytes); err != nil {
		return "", "", "", err
	}
	if _, err := rand.Read(stateBytes); err != nil {
		return "", "", "", err
	}
	codeVerifier = base64.RawURLEncoding.EncodeToString(verifierBytes)
	state = base64.RawURLEncoding.EncodeToString(stateBytes)
	challengeHash := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(challengeHash[:])

	q := url.Values{}
	q.Set("client_id", cfg.ClientID)
	q.Set("response_type", "code")
	q.Set("redirect_uri", cfg.RedirectURL)
	q.Set("response_mode", "query")
	q.Set("scope", "openid profile email")
	q.Set("state", state)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")

	endpoint := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/authorize?%s",
		url.PathEscape(cfg.EntraTenantID), q.Encode())
	return endpoint, state, codeVerifier, nil
}

// ExchangeEntraCode tauscht den Authorization Code gegen Entra ID Tokens ein.
func ExchangeEntraCode(ctx context.Context, cfg EntraOIDCConfig, clientSecret, code, codeVerifier string) (map[string]any, error) {
	tokenURL := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", url.PathEscape(cfg.EntraTenantID))
	form := url.Values{}
	form.Set("client_id", cfg.ClientID)
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", cfg.RedirectURL)
	form.Set("code_verifier", codeVerifier)
	if clientSecret != "" {
		form.Set("client_secret", clientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("entra token exchange fehlgeschlagen (HTTP %d)", resp.StatusCode)
	}

	var tokenResp struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil || tokenResp.IDToken == "" {
		return nil, errors.New("ungültiges ID-Token von Entra ID")
	}
	parts := strings.Split(tokenResp.IDToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("ungültiges JWT-Format")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}

// SignToken signiert SessionClaims als kompaktes HMAC-SHA256-Token.
func (m *Manager) SignToken(claims *SessionClaims) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	sig := crypto.ComputeHMACSHA256(m.signingSecret, []byte(encoded))
	return encoded + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyToken verifiziert Signatur und Ablaufzeit eines Bearer-Tokens zeitkonstant.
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
	// Serverseitige Gültigkeitsprüfung: Konto muss existieren, aktiv sein und die Token-Version muss passen.
	// Damit wirken Löschen, Sperren, Rollen-/Mandantenwechsel, Passwort- und MFA-Änderungen sofort.
	if m.repo != nil {
		u, uErr := m.repo.GetUserByID(claims.Subject)
		if uErr != nil || u.Disabled || u.TokenVersion != claims.Ver {
			return nil, i18n.New("msg.auth.session_revoked")
		}
		claims.Restriction = m.restrictionFor(u)
	}
	return &claims, nil
}

// issueSessionUntil erzeugt ein kurzlebiges Token. sessionExp == 0 startet eine neue Sitzung (max. SessionMaxTTL),
// sonst bleibt die absolute Obergrenze der bestehenden Sitzung erhalten.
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

// SealUserTOTPSecret speichert das TOTP-Geheimnis eines Benutzers (global oder mandantengebunden) im Vault.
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

// buildLDAPSimpleBindPacket kodiert einen RFC-4511 LDAPv3 BindRequest in ASN.1 BER.
func buildLDAPSimpleBindPacket(msgID int, bindDN, password string) []byte {
	idBytes, _ := asn1.Marshal(msgID)
	verBytes, _ := asn1.Marshal(3)
	dnBytes, _ := asn1.Marshal([]byte(bindDN))
	// Context-specific primitive tag [0] (0x80) für Simple Auth Password
	pwBytes := append([]byte{0x80, byte(len(password))}, []byte(password)...)
	bindBody := append(append(verBytes, dnBytes...), pwBytes...)
	// Application 0 (0x60) BindRequest
	bindApp := append([]byte{0x60, byte(len(bindBody))}, bindBody...)
	seqBody := append(idBytes, bindApp...)
	return append([]byte{0x30, byte(len(seqBody))}, seqBody...)
}

func isLDAPBindSuccess(packet []byte) bool {
	// Prüft im LDAPMessage BindResponse (0x61) auf resultCode ENUMERATED 0 (success: 0x0a 0x01 0x00)
	for i := 0; i+2 < len(packet); i++ {
		if packet[i] == 0x0a && packet[i+1] == 0x01 && packet[i+2] == 0x00 {
			return true
		}
	}
	return false
}
