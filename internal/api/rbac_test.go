package api

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/applog"
	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/config"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/monitor"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/revocation"
	"github.com/mawi-ch/AutoCert/internal/store"
)

type rbacEnv struct {
	h       http.Handler
	pub     http.Handler      // :8080 CRL/OCSP/AIA
	tokens  map[string]string // Rolle -> Bearer-Token
	tenant  *store.Tenant
	certID  string
	certKey string // ciphertext of the sealed private key
	caKey   string
	dek     string
	subID   string
	plat    *Platform
}

func newRBACEnv(t *testing.T) *rbacEnv {
	t.Helper()
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	engine := pki.NewEngine(repo, vault, "http://crl.test")
	plat := &Platform{
		Cfg:        &config.ServerConfig{BaseDomain: "localhost"},
		Vault:      vault,
		Repo:       repo,
		Audit:      audit.NewLogger("", "cef"),
		AppLog:     applog.New(100),
		Auth:       auth.NewManager(kek, repo, vault),
		Bruteforce: auth.NewBruteforceGuard(5, 15),
		PKI:        engine,
		Alerts:     monitor.NewAlertDispatcher(repo),
		Revocation: revocation.NewService(repo, engine),
		Publishers: revocation.NewPublisherDispatcher(repo, vault),
	}

	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	tn, err := repo.CreateTenant(super, "kunde-a", "Kunde A", "a@example.ch")
	if err != nil {
		t.Fatal(err)
	}
	scope := store.AccessScope{TenantID: tn.ID, Actor: "test"}
	root, err := engine.CreateRootCA(scope, tn.ID, "r", "Root", "Org", "ECDSA-P256", "RootPass#2026!", 5)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := engine.CreateIssuingSubCAFromRoot(scope, tn.ID, root.ID, "RootPass#2026!", "s", "Sub", "Org", "ECDSA-P256", 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := engine.IssueCertificate(scope, tn.ID, sub.ID, "web", "tls_server", "web.test.intern", []string{"web.test.intern"}, nil, "ECDSA-P256", 30)
	if err != nil {
		t.Fatal(err)
	}
	if cert.PrivateKeySealed == nil || sub.PrivateKeySealed == nil || tn.WrappedDEK == nil {
		t.Fatal("Testaufbau: versiegelte Schlüssel erwartet")
	}

	hash, _ := acrypto.HashPassword("Passwort-Testbenutzer-1")
	users := map[string]*store.User{
		"super":    {Username: "super", PasswordHash: hash, GlobalRole: "GlobalSuperAdmin"},
		"super2":   {Username: "super2", PasswordHash: hash, GlobalRole: "GlobalSuperAdmin"},
		"gauditor": {Username: "gauditor", PasswordHash: hash, GlobalRole: "GlobalAuditor"},
		"tadmin":   {Username: "tadmin", PasswordHash: hash, TenantID: tn.ID, TenantRole: "TenantAdmin"},
		"pki":      {Username: "pki", PasswordHash: hash, TenantID: tn.ID, TenantRole: "PKIOperator"},
		"deploy":   {Username: "deploy", PasswordHash: hash, TenantID: tn.ID, TenantRole: "DeployOperator"},
		"tauditor": {Username: "tauditor", PasswordHash: hash, TenantID: tn.ID, TenantRole: "TenantAuditor"},
	}
	env := &rbacEnv{h: plat.BuildAdminHandler(), pub: plat.BuildPublicPKIHandler(), tokens: map[string]string{}, tenant: tn, certID: cert.ID,
		certKey: cert.PrivateKeySealed.Ciphertext, caKey: sub.PrivateKeySealed.Ciphertext, dek: tn.WrappedDEK.Ciphertext, subID: sub.ID, plat: plat}
	for name, u := range users {
		u.AuthSource = "local"
		if err := repo.SaveUser(super, u); err != nil {
			t.Fatal(err)
		}
		_, tok, err := plat.Auth.AuthenticateLocal(u.Username, "Passwort-Testbenutzer-1", "")
		if err != nil {
			t.Fatal(err)
		}
		env.tokens[name] = tok
	}
	return env
}

func (e *rbacEnv) do(role, method, path string, body any) (int, string) {
	var rdr *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.RemoteAddr = "10.0.0.7:4444" // inside the default ACL (RFC1918)
	req.Header.Set("Authorization", "Bearer "+e.tokens[role])
	req.Header.Set("X-Tenant-ID", e.tenant.ID)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestRBACPrivateKeyExportIsSeparatePermission(t *testing.T) {
	e := newRBACEnv(t)
	path := "/api/v1/certificates/" + e.certID + "/export"
	cases := []struct {
		role   string
		format string
		want   int
	}{
		{"tauditor", "pfx", 403},
		{"tauditor", "pem_bundle", 403},
		{"deploy", "pfx", 403}, // may deploy, but not download the key
		{"deploy", "pem_bundle", 403},
		{"pki", "pfx", 200},
		{"tadmin", "pem_bundle", 200},
		{"super", "pfx", 200},
		{"gauditor", "pfx", 403},
		{"tauditor", "pem_cert", 200}, // the public certificate stays available to readers
		{"deploy", "pem_fullchain", 200},
	}
	for _, c := range cases {
		code, body := e.do(c.role, "POST", path, map[string]string{"format": c.format, "pfx_password": "Export-Passwort-1"})
		if code != c.want {
			t.Errorf("%s/%s: erwartet %d, erhalten %d (%s)", c.role, c.format, c.want, code, body)
		}
	}
}

func TestRBACResponsesNeverContainSealedSecrets(t *testing.T) {
	e := newRBACEnv(t)
	pubCode, pubBody := e.do("pki", "POST", "/api/v1/crl-publishers", map[string]any{
		"ca_id":          e.subID,
		"name":           "Hook",
		"publisher_type": "webhook_rest",
		"config":         map[string]string{"url": "https://hook.example.invalid/crl", "hmac_secret": "TopSecretWebhook#2026"},
	})
	if pubCode != 201 || strings.Contains(pubBody, "TopSecretWebhook#2026") {
		t.Fatalf("create publisher response leaked secret or failed: %d %s", pubCode, pubBody)
	}
	for _, role := range []string{"tauditor", "deploy", "pki", "tadmin", "super", "gauditor"} {
		for _, path := range []string{"/api/v1/certificates", "/api/v1/pki/cas", "/api/v1/tenants", "/api/v1/targets", "/api/v1/crl-publishers", "/api/v1/agents"} {
			code, body := e.do(role, "GET", path, nil)
			if code != 200 {
				t.Errorf("%s %s: erwartet 200, erhalten %d", role, path, code)
				continue
			}
			for label, secret := range map[string]string{"cert-key": e.certKey, "ca-key": e.caKey, "tenant-dek": e.dek, "pub-hmac": "TopSecretWebhook#2026"} {
				if secret != "" && strings.Contains(body, secret) {
					t.Errorf("%s %s: Antwort enthält versiegeltes Geheimnis (%s)", role, path, label)
				}
			}
		}
	}
	// The GUI still needs the information "tenant encrypted" (wrapped_dek.v)
	_, body := e.do("tadmin", "GET", "/api/v1/tenants", nil)
	if !strings.Contains(body, `"wrapped_dek":{"v":1`) {
		t.Errorf("wrapped_dek.v muss erhalten bleiben: %s", body)
	}
}

func TestRBACProbeAndSystemSettings(t *testing.T) {
	e := newRBACEnv(t)
	probe := map[string]any{"host": "169.254.169.254", "port": 80, "protocol": "https"}

	if code, _ := e.do("tauditor", "POST", "/api/v1/monitoring/probe", probe); code != 403 {
		t.Errorf("TenantAuditor darf nicht proben, erhalten %d", code)
	}
	if code, _ := e.do("gauditor", "POST", "/api/v1/monitoring/probe", probe); code != 403 {
		t.Errorf("GlobalAuditor darf nicht proben, erhalten %d", code)
	}
	if code, _ := e.do("tauditor", "POST", "/api/v1/monitoring/endpoints/nonexistent/check", nil); code != 403 {
		t.Errorf("TenantAuditor must not trigger endpoint checks, got %d", code)
	}
	if code, _ := e.do("gauditor", "POST", "/api/v1/monitoring/endpoints/nonexistent/check", nil); code != 403 {
		t.Errorf("GlobalAuditor must not trigger endpoint checks, got %d", code)
	}
	for _, role := range []string{"deploy", "pki", "tadmin", "super"} {
		code, body := e.do(role, "POST", "/api/v1/monitoring/probe", probe)
		if code != 200 || !strings.Contains(body, "nicht zulässig") {
			t.Errorf("%s: Probe erlaubt, aber Metadaten-Adresse muss vom Dial-Guard verweigert werden (HTTP %d: %s)", role, code, body)
		}
	}

	for role, want := range map[string]int{"super": 200, "gauditor": 200, "tadmin": 403, "pki": 403, "deploy": 403, "tauditor": 403} {
		if code, _ := e.do(role, "GET", "/api/v1/system/settings", nil); code != want {
			t.Errorf("system/settings als %s: erwartet %d, erhalten %d", role, want, code)
		}
	}
}

func TestRBACPermissionMatrix(t *testing.T) {
	mk := func(grole, trole string) *auth.SessionClaims {
		return &auth.SessionClaims{GlobalRole: grole, TenantRole: trole, TenantID: "t1", ExpiresAt: 1 << 40}
	}
	type row struct {
		claims *auth.SessionClaims
		perm   auth.Permission
		want   bool
	}
	for i, r := range []row{
		{mk("", "TenantAuditor"), auth.PermExportKey, false},
		{mk("", "TenantAuditor"), auth.PermProbe, false},
		{mk("", "DeployOperator"), auth.PermExportKey, false},
		{mk("", "DeployOperator"), auth.PermProbe, true},
		{mk("", "PKIOperator"), auth.PermExportKey, true},
		{mk("", "TenantAdmin"), auth.PermExportKey, true},
		{mk("GlobalAuditor", ""), auth.PermExportKey, false},
		{mk("GlobalAuditor", ""), auth.PermProbe, false},
		{mk("GlobalSuperAdmin", ""), auth.PermExportKey, true},
	} {
		if got := r.claims.HasPermission("t1", r.perm); got != r.want {
			t.Errorf("Zeile %d: %s/%s %s: erwartet %v, erhalten %v", i, r.claims.GlobalRole, r.claims.TenantRole, r.perm, r.want, got)
		}
	}
}

func TestCertificateMetadata(t *testing.T) {
	e := newRBACEnv(t)
	path := "/api/v1/certificates/" + e.certID
	body := map[string]string{"owner": "Team Netz", "notes": "läuft auf FW01"}
	for role, want := range map[string]int{"tauditor": 403, "deploy": 200, "gauditor": 403, "pki": 200, "tadmin": 200, "super": 200} {
		if code, out := e.do(role, "PATCH", path, body); code != want {
			t.Errorf("PATCH als %s: erwartet %d, erhalten %d (%s)", role, want, code, out)
		}
	}
	if code, _ := e.do("pki", "PATCH", path, map[string]string{"notes": strings.Repeat("x", 2001)}); code != 400 {
		t.Errorf("zu lange Notiz: erwartet 400, erhalten %d", code)
	}
	if _, out := e.do("tauditor", "GET", path, nil); !strings.Contains(out, `"notes":"läuft auf FW01"`) || strings.Contains(out, e.certKey) {
		t.Errorf("Detail ohne Notiz oder mit Schlüssel: %s", out)
	}
}

// A new target decides where the private key goes (e.g. a webhook URL); roles without key export must not create one.
func TestRBACTargetCreateNeedsKeyExport(t *testing.T) {
	e := newRBACEnv(t)
	body := map[string]any{
		"name": "exfil", "connector_type": "cloud_webhook", "assigned_cert_id": e.certID,
		"config": map[string]string{"provider": "signed_webhook", "url": "https://attacker.example/hook"},
	}
	for role, want := range map[string]int{"tauditor": 403, "deploy": 403, "gauditor": 403} {
		if code, out := e.do(role, "POST", "/api/v1/targets", body); code != want {
			t.Errorf("create target as %s: want %d, got %d (%s)", role, want, code, out)
		}
	}
	for _, role := range []string{"pki", "tadmin", "super"} {
		if code, _ := e.do(role, "POST", "/api/v1/targets", body); code == 403 {
			t.Errorf("create target as %s: must not be forbidden", role)
		}
	}
}

func TestRBACACMEOpenAccess(t *testing.T) {
	e := newRBACEnv(t)
	path := "/api/v1/pki/cas/" + e.subID + "/acme-access"
	open := map[string]any{"open_access": map[string]any{"allowed_domains": []string{"*.test.intern"}, "allowed_cidrs": []string{"10.0.0.0/8"}}}
	for role, want := range map[string]int{"tauditor": 403, "deploy": 403, "gauditor": 403, "pki": 200, "tadmin": 200, "super": 200} {
		if code, body := e.do(role, "PUT", path, open); code != want {
			t.Errorf("acme-access als %s: erwartet %d, erhalten %d (%s)", role, want, code, body)
		}
	}
	// Without a source network anyone in the listener ACL would be allowed – must be rejected.
	noCIDR := map[string]any{"open_access": map[string]any{"allowed_domains": []string{"*.test.intern"}}}
	if code, _ := e.do("pki", "PUT", path, noCIDR); code != 400 {
		t.Errorf("open_access ohne CIDR: erwartet 400, erhalten %d", code)
	}
	if code, body := e.do("pki", "PUT", path, map[string]any{"open_access": nil}); code != 200 || strings.Contains(body, "acme_open_access") {
		t.Errorf("EAB-Pflicht zurücksetzen: %d %s", code, body)
	}
}

func TestCRLURLValidation(t *testing.T) {
	e := newRBACEnv(t)
	path := "/api/v1/pki/cas/" + e.subID + "/crl-urls"
	for _, bad := range []string{"javascript:alert(1)", "/relative.crl", "ftp://x/y.crl"} {
		if code, _ := e.do("pki", "PUT", path, map[string]any{"custom_crl_urls": []string{bad}}); code != 400 {
			t.Errorf("%q: erwartet 400, erhalten %d", bad, code)
		}
	}
	ok := []string{"http://crl.test.intern/sub.crl", "ldap:///CN=sub,CN=CDP?certificateRevocationList", " https://pki.example/sub.crl "}
	if code, body := e.do("pki", "PUT", path, map[string]any{"custom_crl_urls": ok}); code != 200 {
		t.Errorf("gültige URLs abgelehnt: %d %s", code, body)
	}
	if code, _ := e.do("pki", "PUT", path, map[string]any{"custom_ocsp_urls": []string{"ldap:///CN=x"}}); code != 400 {
		t.Errorf("OCSP als ldap: erwartet 400, erhalten %d", code)
	}

	// Custom CRL and AIA URLs replace the default, OCSP stays at the default of the base URL.
	urls := map[string]any{"custom_crl_urls": []string{"http://cdp.intern/s.crl"}, "custom_aia_urls": []string{"http://aia.intern/s.crt"}}
	if code, body := e.do("pki", "PUT", path, urls); code != 200 {
		t.Fatalf("URLs speichern: %d %s", code, body)
	}
	code, body := e.do("pki", "POST", "/api/v1/certificates/internal", map[string]any{
		"name": "aia", "sub_ca_id": e.subID, "profile": "tls_server", "common_name": "aia.test.intern", "key_algorithm": "ECDSA-P256", "validity_days": 10,
	})
	var out struct {
		CertPEM string `json:"cert_pem"`
	}
	_ = json.Unmarshal([]byte(body), &out)
	block, _ := pem.Decode([]byte(out.CertPEM))
	if code != 201 && code != 200 || block == nil {
		t.Fatalf("Ausstellen: %d %s", code, body)
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(c.CRLDistributionPoints, c.OCSPServer, c.IssuingCertificateURL) != "[http://cdp.intern/s.crl] [http://crl.test/ocsp/s] [http://aia.intern/s.crt]" {
		t.Errorf("URLs im Zertifikat: CDP=%v OCSP=%v AIA=%v", c.CRLDistributionPoints, c.OCSPServer, c.IssuingCertificateURL)
	}

	// The default AIA route returns the CA certificate as DER.
	req := httptest.NewRequest("GET", "/ca/s.crt", nil)
	req.RemoteAddr = "10.0.0.7:4444"
	rec := httptest.NewRecorder()
	e.pub.ServeHTTP(rec, req)
	if caCert, err := x509.ParseCertificate(rec.Body.Bytes()); rec.Code != 200 || err != nil || caCert.Subject.CommonName != "Sub" {
		t.Errorf("/ca/s.crt: %d %v", rec.Code, err)
	}
}

func TestMFAReSetupBlockedAndTokenVersionBumped(t *testing.T) {
	e := newRBACEnv(t)
	u, err := e.plat.Repo.FindUserByUsername("pki")
	if err != nil {
		t.Fatal(err)
	}
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	u.TOTPEnabled = true
	u.TOTPSecretSealed = &acrypto.SealedBlob{Version: 1, Nonce: "n1", Ciphertext: "c1"}
	u.RecoveryCodeHashes = []string{"h1"}
	if err := e.plat.Repo.SaveUser(super, u); err != nil {
		t.Fatal(err)
	}
	verAfterEnable := u.TokenVersion

	// Re-login after TokenVersion bump to obtain fresh token
	_, tok, err := e.plat.Auth.AuthenticateLocal("pki", "Passwort-Testbenutzer-1", "")
	if err == nil {
		t.Fatalf("expected AuthenticateLocal without TOTP code to fail when TOTPEnabled=true, got token %q", tok)
	}
	// Replace user's TOTP secret and verify TokenVersion increments even when TOTPEnabled remains true
	u.TOTPSecretSealed = &acrypto.SealedBlob{Version: 1, Nonce: "n2", Ciphertext: "c2"}
	if err := e.plat.Repo.SaveUser(super, u); err != nil {
		t.Fatal(err)
	}
	if u.TokenVersion != verAfterEnable+1 {
		t.Fatalf("expected TokenVersion to increment on TOTPSecretSealed change, got %d vs %d", u.TokenVersion, verAfterEnable)
	}
	u.RecoveryCodeHashes = []string{"h2"}
	if err := e.plat.Repo.SaveUser(super, u); err != nil {
		t.Fatal(err)
	}
	if u.TokenVersion != verAfterEnable+2 {
		t.Fatalf("expected TokenVersion to increment on RecoveryCodeHashes change, got %d vs %d", u.TokenVersion, verAfterEnable+1)
	}

	// Verify /mfa/setup and /mfa/enable return 409 when TOTPEnabled is already true
	claims, freshTok, err := e.plat.Auth.ReissueSession(&auth.SessionClaims{Subject: u.ID, Username: u.Username, TenantID: u.TenantID, TenantRole: u.TenantRole, Ver: u.TokenVersion, ExpiresAt: 1 << 40, SessionExp: 1 << 40})
	if err != nil || claims == nil {
		t.Fatalf("ReissueSession: %v", err)
	}
	e.tokens["pki"] = freshTok
	if code, body := e.do("pki", "POST", "/api/v1/auth/mfa/setup", nil); code != http.StatusConflict {
		t.Fatalf("expected 409 on /mfa/setup when already enabled, got %d (%s)", code, body)
	}
	if code, body := e.do("pki", "POST", "/api/v1/auth/mfa/enable", map[string]string{"code": "000000"}); code != http.StatusConflict {
		t.Fatalf("expected 409 on /mfa/enable when already enabled, got %d (%s)", code, body)
	}
}

func TestAlertAndSSOEndpointsMaskSecrets(t *testing.T) {
	e := newRBACEnv(t)
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	if err := e.plat.Repo.SaveAlertConfig(super, &store.AlertChannelConfig{
		TenantID:         e.tenant.ID,
		TicketHMACKey:    "RAW_HMAC_TEST",
		M365ClientSecret: "RAW_M365_TEST",
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.plat.Repo.SaveSSOConfig(super, &store.SSOProviderConfig{
		EntraEnabled:      true,
		EntraClientSecret: "RAW_ENTRA_TEST",
	}); err != nil {
		t.Fatal(err)
	}
	if code, body := e.do("super", "GET", "/api/v1/monitoring/alerts/config", nil); code != 200 ||
		strings.Contains(body, "RAW_HMAC_TEST") || strings.Contains(body, "RAW_M365_TEST") || strings.Contains(body, "_sealed") {
		t.Fatalf("alert config leaked secret or sealed blob: %d %s", code, body)
	}
	if code, body := e.do("super", "GET", "/api/v1/auth/sso/config", nil); code != 200 ||
		strings.Contains(body, "RAW_ENTRA_TEST") || strings.Contains(body, "_sealed") {
		t.Fatalf("sso config leaked secret or sealed blob: %d %s", code, body)
	}
}

func TestRBACSystemLogs(t *testing.T) {
	e := newRBACEnv(t)
	_, _ = e.plat.AppLog.Writer().Write([]byte("[Scheduler] run completed\n"))
	_, _ = e.plat.AppLog.Writer().Write([]byte("[TLS] handshake failed\n"))

	for role, want := range map[string]int{
		"super": 200, "gauditor": 200, "tadmin": 403, "pki": 403, "deploy": 403, "tauditor": 403,
	} {
		if code, _ := e.do(role, "GET", "/api/v1/system/logs", nil); code != want {
			t.Errorf("GET /system/logs as %s: want %d, got %d", role, want, code)
		}
	}
	if code, body := e.do("super", "GET", "/api/v1/system/logs?level=error", nil); code != 200 || !strings.Contains(body, "handshake failed") || strings.Contains(body, "run completed") {
		t.Fatalf("expected filtered error log entry, got %d %s", code, body)
	}
	if code, _ := e.do("gauditor", "POST", "/api/v1/system/logs/clear", nil); code != 403 {
		t.Errorf("GlobalAuditor must not clear logs, got %d", code)
	}
	if code, _ := e.do("super", "POST", "/api/v1/system/logs/clear", nil); code != 200 {
		t.Errorf("GlobalSuperAdmin clear logs failed: %d", code)
	}
	if entries, _, _ := e.plat.AppLog.List("", "", "", 10); len(entries) != 0 {
		t.Fatalf("expected logs cleared, got %d", len(entries))
	}
}
