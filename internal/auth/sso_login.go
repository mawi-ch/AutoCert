package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// AuthenticatePassword signs in local accounts (Argon2id) and AD accounts (LDAPS bind against the configured DC).
// AD accounts must be created beforehand (role!); without "@" the domain suffix from the SSO configuration is appended.
func (m *Manager) AuthenticatePassword(ctx context.Context, username, password, totpCode string) (*SessionClaims, string, error) {
	sso := m.repo.GetSSOConfig()
	u, err := m.repo.FindUserByUsername(username)
	if err != nil && sso.ADEnabled && sso.ADDomainSuffix != "" && !strings.Contains(username, "@") {
		u, err = m.repo.FindUserByUsername(username + "@" + strings.TrimPrefix(sso.ADDomainSuffix, "@"))
	}
	if err != nil || u.AuthSource != "ad_ldaps" {
		return m.AuthenticateLocal(username, password, totpCode)
	}
	if u.Disabled || !sso.ADEnabled || sso.ADLDAPSHostPort == "" {
		return nil, "", i18n.New("msg.auth.invalid_credentials")
	}
	host, _, _ := net.SplitHostPort(sso.ADLDAPSHostPort)
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, InsecureSkipVerify: sso.ADInsecureSkipTLS}
	if err := m.AuthenticateADLDAPS(ctx, sso.ADLDAPSHostPort, u.Username, password, tlsCfg); err != nil {
		return nil, "", i18n.New("msg.auth.invalid_credentials")
	}
	if u.TOTPEnabled {
		if u, err = m.verifySecondFactor(u, totpCode); err != nil {
			return nil, "", err
		}
	}
	return m.issueSessionUntil(u, 0)
}

// --- Microsoft Entra ID: authorization code + PKCE, verified ID token, one-time code for the UI ---

const (
	entraFlowTTL  = 10 * time.Minute
	ssoCodeTTL    = time.Minute
	ssoMaxEntries = 1000
)

var guidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type entraFlow struct {
	verifier, nonce string
	exp             time.Time
}

type ssoCode struct {
	claims *SessionClaims
	token  string
	exp    time.Time
}

type entraState struct {
	mu        sync.Mutex
	flows     map[string]entraFlow // state -> Flow
	codes     map[string]ssoCode   // one-time code -> session
	keys      map[string]*rsa.PublicKey
	keysAt    time.Time
	keysFor   string
	authority string       // default https://login.microsoftonline.com (tests: fake IdP)
	client    *http.Client // default 10s timeout
}

func (m *Manager) entra() *entraState {
	m.entraOnce.Do(func() {
		m.entraSt = &entraState{
			flows:     map[string]entraFlow{},
			codes:     map[string]ssoCode{},
			authority: "https://login.microsoftonline.com",
			client:    &http.Client{Timeout: 10 * time.Second},
		}
	})
	return m.entraSt
}

func randToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func entraConfigured(cfg *store.SSOProviderConfig) bool {
	// Only a concrete tenant GUID: "common"/"organizations" would allow accounts of foreign tenants.
	return cfg.EntraEnabled && guidRe.MatchString(cfg.EntraTenantID) && cfg.EntraClientID != "" && cfg.EntraRedirectURL != ""
}

// EntraLoginURL starts a sign-in: state, PKCE verifier and nonce stay on the server (10 minutes, single use).
func (m *Manager) EntraLoginURL(cfg *store.SSOProviderConfig) (string, error) {
	if !entraConfigured(cfg) {
		return "", i18n.New("msg.api.entra_not_configured")
	}
	st := m.entra()
	state, verifier, nonce := randToken(16), randToken(32), randToken(16)
	st.mu.Lock()
	now := time.Now()
	for k, f := range st.flows {
		if now.After(f.exp) {
			delete(st.flows, k)
		}
	}
	if len(st.flows) >= ssoMaxEntries {
		st.mu.Unlock()
		return "", i18n.New("msg.auth.sso_busy")
	}
	st.flows[state] = entraFlow{verifier: verifier, nonce: nonce, exp: now.Add(entraFlowTTL)}
	st.mu.Unlock()

	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{}
	q.Set("client_id", cfg.EntraClientID)
	q.Set("response_type", "code")
	q.Set("redirect_uri", cfg.EntraRedirectURL)
	q.Set("response_mode", "query")
	q.Set("scope", "openid profile email")
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	q.Set("code_challenge_method", "S256")
	tenantID := strings.ToLower(strings.TrimSpace(cfg.EntraTenantID))
	return fmt.Sprintf("%s/%s/oauth2/v2.0/authorize?%s", st.authority, tenantID, q.Encode()), nil
}

// EntraCallback exchanges the code, verifies the ID token (signature, iss, aud, exp/nbf, nonce) and maps it to a
// previously created Entra account. The result is a one-time code (60 s) that the UI exchanges for the session token.
func (m *Manager) EntraCallback(ctx context.Context, cfg *store.SSOProviderConfig, state, code string) (oneTime, username string, err error) {
	if !entraConfigured(cfg) {
		return "", "", i18n.New("msg.api.entra_not_configured")
	}
	st := m.entra()
	st.mu.Lock()
	flow, ok := st.flows[state]
	delete(st.flows, state)
	st.mu.Unlock()
	if !ok || time.Now().After(flow.exp) || code == "" {
		return "", "", i18n.New("msg.auth.sso_state_invalid")
	}
	idToken, err := m.entraExchange(ctx, cfg, code, flow.verifier)
	if err != nil {
		return "", "", err
	}
	claims, err := m.verifyEntraIDToken(ctx, cfg, idToken, flow.nonce)
	if err != nil {
		return "", "", err
	}
	oid, _ := claims["oid"].(string)
	oid = strings.TrimSpace(oid)
	username, _ = claims["preferred_username"].(string)
	if username == "" {
		username, _ = claims["upn"].(string)
	}
	var u *store.User
	if oid != "" {
		if byOID, oErr := m.repo.FindUserByEntraOID(oid); oErr == nil {
			u = byOID
		}
	}
	if u == nil {
		byName, uErr := m.repo.FindUserByUsername(username)
		if username == "" || uErr != nil {
			return "", username, i18n.New("msg.auth.sso_user_unknown")
		}
		if byName.EntraOID != "" && byName.EntraOID != oid {
			return "", username, i18n.New("msg.auth.sso_user_unknown")
		}
		u = byName
	}
	if u.Disabled || u.AuthSource != "entra_oidc" {
		return "", u.Username, i18n.New("msg.auth.sso_user_unknown")
	}
	if oid != "" && u.EntraOID == "" {
		u.EntraOID = oid
		_ = m.repo.SaveUser(store.AccessScope{IsSuperAdmin: true, Actor: "auth-sso"}, u)
	}
	sess, tok, err := m.issueSessionUntil(u, 0)
	if err != nil {
		return "", u.Username, err
	}
	oneTime = randToken(24)
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	for k, c := range st.codes {
		if now.After(c.exp) {
			delete(st.codes, k)
		}
	}
	if len(st.codes) >= ssoMaxEntries {
		return "", u.Username, i18n.New("msg.auth.sso_busy")
	}
	st.codes[oneTime] = ssoCode{claims: sess, token: tok, exp: now.Add(ssoCodeTTL)}
	return oneTime, u.Username, nil
}

// RedeemSSOCode redeems a one-time code exactly once.
func (m *Manager) RedeemSSOCode(code string) (*SessionClaims, string, error) {
	st := m.entra()
	st.mu.Lock()
	c, ok := st.codes[code]
	delete(st.codes, code)
	st.mu.Unlock()
	if !ok || time.Now().After(c.exp) {
		return nil, "", i18n.New("msg.auth.sso_state_invalid")
	}
	return c.claims, c.token, nil
}

func (m *Manager) entraExchange(ctx context.Context, cfg *store.SSOProviderConfig, code, verifier string) (string, error) {
	st := m.entra()
	form := url.Values{}
	form.Set("client_id", cfg.EntraClientID)
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", cfg.EntraRedirectURL)
	form.Set("code_verifier", verifier)
	if cfg.EntraClientSecret != "" {
		form.Set("client_secret", cfg.EntraClientSecret)
	}
	tenantID := strings.ToLower(strings.TrimSpace(cfg.EntraTenantID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/%s/oauth2/v2.0/token", st.authority, tenantID), strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := st.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("Entra token request failed: %w", err)
	}
	defer resp.Body.Close()
	var out struct {
		IDToken string `json:"id_token"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&out) != nil || out.IDToken == "" {
		return "", i18n.New("msg.auth.sso_token_invalid")
	}
	return out.IDToken, nil
}

func (m *Manager) verifyEntraIDToken(ctx context.Context, cfg *store.SSOProviderConfig, idToken, nonce string) (map[string]any, error) {
	bad := i18n.New("msg.auth.sso_token_invalid")
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, bad
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	hb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	pb, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || json.Unmarshal(hb, &hdr) != nil || hdr.Alg != "RS256" {
		return nil, bad
	}
	tenantID := strings.ToLower(strings.TrimSpace(cfg.EntraTenantID))
	key, err := m.entraKey(ctx, tenantID, hdr.Kid)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig) != nil {
		return nil, bad
	}
	var c map[string]any
	if json.Unmarshal(pb, &c) != nil {
		return nil, bad
	}
	now := float64(time.Now().Unix())
	exp, _ := c["exp"].(float64)
	nbf, hasNbf := c["nbf"].(float64)
	iat, hasIat := c["iat"].(float64)
	iss, _ := c["iss"].(string)
	sub, _ := c["sub"].(string)
	tid, _ := c["tid"].(string)
	gotNonce, _ := c["nonce"].(string)
	audOK := false
	switch a := c["aud"].(type) {
	case string:
		audOK = a == cfg.EntraClientID
	case []any:
		for _, item := range a {
			if s, ok := item.(string); ok && s == cfg.EntraClientID {
				audOK = true
				break
			}
		}
		if audOK && len(a) > 1 {
			azp, _ := c["azp"].(string)
			audOK = azp == cfg.EntraClientID
		}
	}
	const skew = 120
	if strings.TrimSpace(sub) == "" || iss != m.entra().authority+"/"+tenantID+"/v2.0" || !strings.EqualFold(tid, tenantID) || !audOK ||
		exp+skew < now || (hasNbf && nbf-skew > now) || (hasIat && iat-skew > now) || gotNonce == "" || gotNonce != nonce {
		return nil, bad
	}
	return c, nil
}

// entraKey returns the signing key from the tenant's JWKS (cached for 1 h, reloaded for an unknown kid).
func (m *Manager) entraKey(ctx context.Context, tenantID, kid string) (*rsa.PublicKey, error) {
	st := m.entra()
	st.mu.Lock()
	k := st.keys[kid]
	fresh := st.keysFor == tenantID && time.Since(st.keysAt) < time.Hour
	st.mu.Unlock()
	if k != nil && fresh {
		return k, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/%s/discovery/v2.0/keys", st.authority, tenantID), nil)
	if err != nil {
		return nil, err
	}
	resp, err := st.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Entra JWKS request failed: %w", err)
	}
	defer resp.Body.Close()
	var set struct {
		Keys []struct {
			Kty, Use, Kid, N, E string
		} `json:"keys"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&set) != nil {
		return nil, i18n.New("msg.auth.sso_token_invalid")
	}
	keys := map[string]*rsa.PublicKey{}
	for _, j := range set.Keys {
		if j.Kty != "RSA" || (j.Use != "" && j.Use != "sig") {
			continue
		}
		n, errN := base64.RawURLEncoding.DecodeString(j.N)
		e, errE := base64.RawURLEncoding.DecodeString(j.E)
		if errN != nil || errE != nil || len(e) > 4 || len(n) < 256 {
			continue
		}
		expInt := int(new(big.Int).SetBytes(e).Int64())
		if expInt < 3 || expInt%2 == 0 {
			continue
		}
		keys[j.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: expInt}
	}
	st.mu.Lock()
	st.keys, st.keysAt, st.keysFor = keys, time.Now(), tenantID
	st.mu.Unlock()
	if keys[kid] == nil {
		return nil, i18n.New("msg.auth.sso_token_invalid")
	}
	return keys[kid], nil
}
