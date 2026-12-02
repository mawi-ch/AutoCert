package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/acmeclient"
	"github.com/mawi-ch/AutoCert/internal/acmeserver"
	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/config"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/deploy"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/monitor"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/revocation"
	"github.com/mawi-ch/AutoCert/internal/scheduler"
	"github.com/mawi-ch/AutoCert/internal/store"
	"github.com/mawi-ch/AutoCert/internal/ui"
	"github.com/mawi-ch/AutoCert/internal/version"
)

// Platform bündelt alle Subsysteme und erzeugt die drei strikt voneinander isolierten HTTP-Handler:
// 1. AdminHandler (:8443 HTTPS)  -> Web-UI & Admin/CLI REST-API (mit IP-Allowlist, Auth/MFA & RBAC)
// 2. EnrollHandler (:8444 HTTPS) -> Interner RFC-8555 ACME-Server & Agent/Site-Relay mTLS-API
// 3. CRLHandler (:8080 HTTP)     -> Read-Only RFC-5280 CRL (DER/PEM/JSON/CSV) & RFC-6960 OCSP
type Platform struct {
	Cfg        *config.ServerConfig
	Vault      *acrypto.EnvelopeVault
	Repo       *store.Repository
	Audit      *audit.Logger
	Auth       *auth.Manager
	Bruteforce *auth.BruteforceGuard
	PKI        *pki.Engine
	Revocation *revocation.Service
	Publishers *revocation.PublisherDispatcher
	ACMEServer *acmeserver.Server
	CEPCES     *acmeserver.CEPCESHandler
	ACMEClient *acmeclient.Manager
	Deploy     *deploy.Engine
	Alerts     *monitor.AlertDispatcher
	Scheduler  *scheduler.Service

	limiterOnce sync.Once
	limiter     *auth.RateLimiter
}

// rateLimiter liefert den gemeinsamen Limiter aller Listener (Rate aus der Systemeinstellung, zur Laufzeit änderbar).
func (p *Platform) rateLimiter() *auth.RateLimiter {
	p.limiterOnce.Do(func() {
		rps := 0
		if p.Cfg != nil {
			rps = p.Cfg.RateLimitRPS
		}
		p.limiter = auth.NewRateLimiter(rps)
	})
	return p.limiter
}

// BuildAdminHandler erstellt den Handler ausschliesslich für Port 8443 (IP-Allowlist + SecurityHeaders).
func (p *Platform) BuildAdminHandler() http.Handler {
	mux := http.NewServeMux()

	// Unauthentifizierte Login-Endpunkte (geschützt durch IP-Allowlist + Bruteforce-Guard)
	mux.HandleFunc("POST /api/v1/auth/login", p.handleLogin)
	mux.HandleFunc("GET /api/v1/auth/sso/providers", p.handlePublicSSOProviders)
	mux.HandleFunc("GET /api/v1/auth/entra/login", p.handleEntraLoginURL)
	mux.HandleFunc("GET /api/v1/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "listener": "admin-8443", "version": version.Version})
	})

	// Sitzungs-, Konto-, MFA-, SSO- & System-Endpunkte
	mux.HandleFunc("GET /api/v1/auth/sso/config", p.withSession(p.handleGetSSOConfig))
	mux.HandleFunc("PUT /api/v1/auth/sso/config", p.withSession(p.handleSaveSSOConfig))
	mux.HandleFunc("POST /api/v1/auth/sso/test-ad", p.withSession(p.handleTestADLDAPS))
	mux.HandleFunc("GET /api/v1/auth/me", p.withSession(p.handleAuthMe))
	mux.HandleFunc("POST /api/v1/auth/refresh", p.withSession(p.handleRefresh))
	mux.HandleFunc("POST /api/v1/auth/logout", p.withSession(p.handleLogout))
	mux.HandleFunc("POST /api/v1/auth/change-password", p.withSession(p.handleChangePassword))
	mux.HandleFunc("POST /api/v1/auth/mfa/setup", p.withSession(p.handleMFASetup))
	mux.HandleFunc("POST /api/v1/auth/mfa/enable", p.withSession(p.handleMFAEnable))
	mux.HandleFunc("POST /api/v1/auth/mfa/disable", p.withSession(p.handleMFADisable))
	mux.HandleFunc("GET /api/v1/system/info", p.withSession(p.handleSystemInfo))
	mux.HandleFunc("GET /api/v1/system/settings", p.withSession(p.handleGetSystemSettings))
	mux.HandleFunc("PUT /api/v1/system/settings", p.withSession(p.handleUpdateSystemSettings))
	mux.HandleFunc("GET /api/v1/system/scheduler/status", p.withSession(p.handleSchedulerStatus))
	mux.HandleFunc("POST /api/v1/system/scheduler/run", p.withSession(p.handleSchedulerRunNow))
	mux.HandleFunc("GET /api/v1/users", p.withAuth(auth.PermManageUsers, p.handleListUsers))
	mux.HandleFunc("POST /api/v1/users", p.withAuth(auth.PermManageUsers, p.handleCreateUser))
	mux.HandleFunc("PUT /api/v1/users/{id}", p.withAuth(auth.PermManageUsers, p.handleUpdateUser))
	mux.HandleFunc("DELETE /api/v1/users/{id}", p.withAuth(auth.PermManageUsers, p.handleDeleteUser))
	mux.HandleFunc("GET /api/v1/system/docs", p.withSession(p.handleGetSystemDocs))
	mux.HandleFunc("GET /api/v1/system/modules", p.withSession(p.handleGetModules))
	mux.HandleFunc("POST /api/v1/system/modules", p.withSession(p.handleToggleModules))
	mux.HandleFunc("POST /api/v1/system/encryption", p.withSession(p.handleToggleDBEncryption))
	mux.HandleFunc("GET /api/v1/network/firewall-rules", p.withAuth(auth.PermReadTenant, p.handleGetFirewallRules))

	mux.HandleFunc("GET /api/v1/ad/enrollment/config", p.withSession(p.handleGetADEnrollmentConfig))
	mux.HandleFunc("PUT /api/v1/ad/enrollment/config", p.withAuth(auth.PermManagePKI, p.handleSaveADEnrollmentConfig))
	mux.HandleFunc("GET /api/v1/ad/enrollment/gpo-script", p.withSession(p.handleDownloadGPOScript))

	// Authentifizierte Multi-Tenant Admin- & CLI-Endpunkte
	mux.HandleFunc("GET /api/v1/tenants", p.withSession(func(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
		p.handleListTenants(w, r, claims, claims.Scope(""))
	}))
	mux.HandleFunc("POST /api/v1/tenants", p.withSession(func(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
		if claims.GlobalRole != "GlobalSuperAdmin" {
			p.fail(w, r, http.StatusForbidden, "msg.api.tenant_create_superadmin_only")
			return
		}
		p.handleCreateTenant(w, r, claims, store.AccessScope{IsSuperAdmin: true, Actor: claims.Username})
	}))

	mux.HandleFunc("GET /api/v1/pki/cas", p.withAuth(auth.PermReadTenant, p.handleListCAs))
	mux.HandleFunc("POST /api/v1/pki/root-ca", p.withAuth(auth.PermManagePKI, p.handleCreateRootCA))
	mux.HandleFunc("POST /api/v1/pki/sub-ca", p.withAuth(auth.PermManagePKI, p.handleCreateSubCA))
	mux.HandleFunc("PUT /api/v1/pki/cas/{id}/crl-urls", p.withAuth(auth.PermManagePKI, p.handleUpdateCACRLURLs))
	mux.HandleFunc("POST /api/v1/pki/cas/{id}/activate", p.withAuth(auth.PermManagePKI, p.handleActivateExternalSubCA))

	// Öffentliche ACME-Accounts & Schweizer/DACH DNS-01 Provider (0.3.0-alpha)
	mux.HandleFunc("GET /api/v1/dns-providers/templates", p.withSession(p.handleListDNSTemplates))
	mux.HandleFunc("GET /api/v1/dns-providers", p.withAuth(auth.PermReadTenant, p.handleListDNSProviders))
	mux.HandleFunc("POST /api/v1/dns-providers", p.withAuth(auth.PermManagePKI, p.handleCreateDNSProvider))
	mux.HandleFunc("DELETE /api/v1/dns-providers/{id}", p.withAuth(auth.PermManagePKI, p.handleDeleteDNSProvider))
	mux.HandleFunc("POST /api/v1/dns-providers/check-cname", p.withAuth(auth.PermReadTenant, p.handleCheckCNAMEDelegation))

	mux.HandleFunc("GET /api/v1/acme/accounts", p.withAuth(auth.PermReadTenant, p.handleListACMEAccounts))
	mux.HandleFunc("POST /api/v1/acme/accounts", p.withAuth(auth.PermManagePKI, p.handleCreateACMEAccount))
	mux.HandleFunc("DELETE /api/v1/acme/accounts/{id}", p.withAuth(auth.PermManagePKI, p.handleDeleteACMEAccount))

	mux.HandleFunc("GET /api/v1/certificates", p.withAuth(auth.PermReadTenant, p.handleListCerts))
	mux.HandleFunc("GET /api/v1/certificates/{id}", p.withAuth(auth.PermReadTenant, p.handleGetCertificateDetail))
	mux.HandleFunc("POST /api/v1/certificates/public", p.withAuth(auth.PermIssueCert, p.handleOrderPublicCertificate))
	mux.HandleFunc("POST /api/v1/certificates/internal", p.withAuth(auth.PermIssueCert, p.handleIssueInternalCert))
	mux.HandleFunc("POST /api/v1/certificates/import", p.withAuth(auth.PermIssueCert, p.handleImportCertificate))
	mux.HandleFunc("POST /api/v1/certificates/{id}/export", p.withAuth(auth.PermReadTenant, p.handleExportCertificate))
	mux.HandleFunc("POST /api/v1/certificates/{id}/revoke", p.withAuth(auth.PermRevokeCert, p.handleRevokeCert))

	mux.HandleFunc("GET /api/v1/acme/eab", p.withAuth(auth.PermReadTenant, p.handleListEABTokens))
	mux.HandleFunc("POST /api/v1/acme/eab", p.withAuth(auth.PermManagePKI, p.handleCreateEAB))
	mux.HandleFunc("DELETE /api/v1/acme/eab/{id}", p.withAuth(auth.PermManagePKI, p.handleRevokeEABToken))

	mux.HandleFunc("GET /api/v1/crl-publishers", p.withAuth(auth.PermReadTenant, p.handleListCRLPublishers))
	mux.HandleFunc("POST /api/v1/crl-publishers", p.withAuth(auth.PermManagePKI, p.handleCreateCRLPublisher))
	mux.HandleFunc("POST /api/v1/crl-publishers/{id}/publish", p.withAuth(auth.PermManagePKI, p.handlePublishCRLNow))
	mux.HandleFunc("DELETE /api/v1/crl-publishers/{id}", p.withAuth(auth.PermManagePKI, p.handleDeleteCRLPublisher))

	mux.HandleFunc("GET /api/v1/targets/templates", p.withSession(p.handleListTargetTemplates))
	mux.HandleFunc("GET /api/v1/targets", p.withAuth(auth.PermReadTenant, p.handleListTargets))
	mux.HandleFunc("POST /api/v1/targets", p.withAuth(auth.PermDeployTarget, p.handleCreateTarget))
	mux.HandleFunc("PUT /api/v1/targets/{id}/assign", p.withAuth(auth.PermDeployTarget, p.handleAssignTargetCert))
	mux.HandleFunc("POST /api/v1/targets/{id}/deploy", p.withAuth(auth.PermDeployTarget, p.handleDeployTarget))
	mux.HandleFunc("DELETE /api/v1/targets/{id}", p.withAuth(auth.PermDeployTarget, p.handleDeleteTarget))

	mux.HandleFunc("GET /api/v1/agents", p.withAuth(auth.PermReadTenant, p.handleListAgents))
	mux.HandleFunc("POST /api/v1/agents", p.withAuth(auth.PermManagePKI, p.handleCreateAgent))
	mux.HandleFunc("DELETE /api/v1/agents/{id}", p.withAuth(auth.PermManagePKI, p.handleDeleteAgent))
	mux.HandleFunc("GET /api/v1/agents/releases/{file}", p.withSession(func(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims) {
		p.handleDownloadAgentBinary(w, r)
	}))

	mux.HandleFunc("GET /api/v1/monitoring/summary", p.withAuth(auth.PermReadTenant, p.handleMonitoringSummary))
	mux.HandleFunc("GET /api/v1/metrics", p.withAuth(auth.PermReadTenant, p.handlePrometheusMetrics))
	mux.HandleFunc("POST /api/v1/monitoring/probe", p.withAuth(auth.PermProbe, p.handleLiveProbe))
	mux.HandleFunc("GET /api/v1/monitoring/endpoints", p.withAuth(auth.PermReadTenant, p.handleListEndpoints))
	mux.HandleFunc("POST /api/v1/monitoring/endpoints", p.withAuth(auth.PermManagePKI, p.handleCreateEndpoint))
	mux.HandleFunc("POST /api/v1/monitoring/endpoints/{id}/check", p.withAuth(auth.PermReadTenant, p.handleCheckEndpoint))
	mux.HandleFunc("DELETE /api/v1/monitoring/endpoints/{id}", p.withAuth(auth.PermManagePKI, p.handleDeleteEndpoint))
	mux.HandleFunc("GET /api/v1/monitoring/incidents", p.withAuth(auth.PermReadTenant, p.handleListIncidents))
	mux.HandleFunc("POST /api/v1/monitoring/incidents/{id}/resolve", p.withAuth(auth.PermManagePKI, p.handleResolveIncident))
	mux.HandleFunc("GET /api/v1/monitoring/alerts/config", p.withAuth(auth.PermReadTenant, p.handleGetAlertConfig))
	mux.HandleFunc("PUT /api/v1/monitoring/alerts/config", p.withAuth(auth.PermManagePKI, p.handleSaveAlertConfig))
	mux.HandleFunc("POST /api/v1/monitoring/alerts/test", p.withAuth(auth.PermManagePKI, p.handleSendTestAlert))

	mux.HandleFunc("GET /api/v1/audit", p.withAuth(auth.PermVerifyAudit, p.handleListAudit))
	mux.HandleFunc("GET /api/v1/audit/verify", p.withAuth(auth.PermVerifyAudit, p.handleVerifyAudit))

	// Eingebettetes Web-UI (React/SPA via embed.FS)
	mux.Handle("/", ui.Handler())

	secured := auth.SecurityHeadersMiddleware(mux)
	return p.dynamicIPAllowlistMiddleware("admin", secured)
}

func (p *Platform) dynamicIPAllowlistMiddleware(listenerKey string, next http.Handler) http.Handler {
	// Rate-Limit pro Quelladresse und Listener. Er greift NACH der IP-ACL (gesperrte Adressen verbrauchen kein Token).
	// CRL/OCSP wird oft von wenigen Proxy-/NAT-Adressen für viele Clients abgefragt und erhält ein höheres Kontingent.
	mult := 1.0
	if listenerKey == "crl" {
		mult = 4
	}
	next = auth.RateLimitMiddleware(p.rateLimiter(), listenerKey, mult, next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var nets []*net.IPNet
		if p.Repo != nil {
			s := p.Repo.GetSystemSettings(p.defaultSystemSettings())
			var csv string
			switch listenerKey {
			case "admin":
				csv = s.AdminIPAllowlistCSV
			case "acme":
				csv = s.ACMEIPAllowlistCSV
			case "winca":
				csv = s.WinCAIPAllowlistCSV
			case "agent":
				csv = s.AgentIPAllowlistCSV
			case "crl":
				csv = s.CRLIPAllowlistCSV
			}
			if strings.TrimSpace(csv) != "" {
				if parsed, err := config.ParseCIDRList(csv); err == nil {
					nets = parsed
				}
			}
		}
		if len(nets) == 0 && listenerKey == "admin" {
			nets = p.Cfg.AdminIPAllowlist
		}
		if len(nets) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		auth.IPAllowlistMiddleware(nets, next).ServeHTTP(w, r)
	})
}

// BuildEnrollmentHandler erstellt den strikt getrennten Handler für Port 8444 (Interner & Public-Proxy ACME-Server).
func (p *Platform) BuildEnrollmentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/acme/", p.ACMEServer)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "listener": "acme-8444"})
	})
	return p.dynamicIPAllowlistMiddleware("acme", mux)
}

// BuildAgentHandler erstellt den strikt getrennten 5. Listener ausschliesslich für Port 8446 (AutoCert Agent & Site-Relay mTLS).
func (p *Platform) BuildAgentHandler() http.Handler {
	mux := http.NewServeMux()
	// Alle Agent-Routen erfordern ein gültiges mTLS-Client-Zertifikat, das an die agentID gebunden ist.
	mux.HandleFunc("POST /agent/v1/{agentID}/jobs", p.withAgentMTLS(p.handleAgentLeaseJobs))
	mux.HandleFunc("POST /agent/v1/{agentID}/jobs/{jobID}/ack", p.withAgentMTLS(p.handleAgentAckJob))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "listener": "agent-8446"})
	})
	return p.dynamicIPAllowlistMiddleware("agent", mux)
}

// BuildPublicPKIHandler erstellt den Read-Only Plain-HTTP Handler für Port 8080 (RFC-5280 CRL & RFC-6960 OCSP).
func (p *Platform) BuildPublicPKIHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /crl/{file}", p.handleServeCRL)
	mux.HandleFunc("POST /ocsp/{caSlug}", p.handleServeOCSPPost)
	mux.HandleFunc("GET /ocsp/{caSlug}/{reqB64}", p.handleServeOCSPGet)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "listener": "crl-ocsp-8080"})
	})
	return p.dynamicIPAllowlistMiddleware("crl", mux)
}

// BuildWinCAHandler erstellt den modularen 4. Listener ausschliesslich für Port 8445
// (Windows CA / AD Auto-Enrollment: MS-XCEP, MS-WSTEP & GPO-Enrollment).
func (p *Platform) BuildWinCAHandler() http.Handler {
	if p.CEPCES == nil {
		return http.NotFoundHandler()
	}
	return p.dynamicIPAllowlistMiddleware("winca", p.CEPCES.Handler())
}

// --- Admin Handlers ---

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

func (p *Platform) withAuth(requiredPerm auth.Permission, next func(http.ResponseWriter, *http.Request, *auth.SessionClaims, store.AccessScope)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hdr := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(hdr, "Bearer ") {
			p.fail(w, r, http.StatusUnauthorized, "msg.api.token_required")
			return
		}
		claims, err := p.Auth.VerifyToken(strings.TrimPrefix(hdr, "Bearer "))
		if err != nil {
			p.failErr(w, r, http.StatusUnauthorized, err)
			return
		}
		reqTenant := strings.TrimSpace(r.Header.Get("X-Tenant-ID"))
		scope := claims.Scope(reqTenant)
		if !claims.HasPermission(scope.TenantID, requiredPerm) {
			p.fail(w, r, http.StatusForbidden, "msg.api.rbac_forbidden")
			return
		}
		next(w, r, claims, scope)
	}
}

func (p *Platform) handleListTenants(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	writeJSON(w, http.StatusOK, scrubTenants(p.Repo.ListTenants(scope)))
}

func (p *Platform) handleCreateTenant(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Slug         string `json:"slug"`
		Name         string `json:"name"`
		ContactEmail string `json:"contact_email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	t, err := p.Repo.CreateTenant(scope, req.Slug, req.Name, req.ContactEmail)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(t.ID, claims.Username, r.RemoteAddr, "tenant.created", "tenant", t.ID, map[string]string{"slug": t.Slug})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusCreated, scrubTenant(t))
}

func (p *Platform) handleListCAs(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	writeJSON(w, http.StatusOK, scrubCAs(p.Repo.ListCAs(scope)))
}

func (p *Platform) handleCreateRootCA(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	if !p.Repo.IsInternalPKIEnabled() {
		p.fail(w, r, http.StatusServiceUnavailable, "msg.api.pki_module_disabled")
		return
	}
	var req struct {
		Slug           string `json:"slug"`
		CommonName     string `json:"common_name"`
		Organization   string `json:"organization"`
		OrgUnit        string `json:"org_unit"`
		Country        string `json:"country"`
		Locality       string `json:"locality"`
		KeyAlgorithm   string `json:"key_algorithm"`
		RootPassphrase string `json:"root_passphrase"`
		ValidityYears  int    `json:"validity_years"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	ca, err := p.PKI.CreateRootCAWithOptions(scope, scope.TenantID, req.Slug, req.CommonName, req.Organization, req.KeyAlgorithm, req.RootPassphrase, req.ValidityYears, pki.CASubjectOptions{
		Country:  req.Country,
		OrgUnit:  req.OrgUnit,
		Locality: req.Locality,
	})
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "pki.root_created", "ca", ca.ID, map[string]string{"cn": ca.CommonName})
	writeJSON(w, http.StatusCreated, scrubCA(ca))
}

func (p *Platform) handleCreateSubCA(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	if !p.Repo.IsInternalPKIEnabled() {
		p.fail(w, r, http.StatusServiceUnavailable, "msg.api.pki_module_disabled")
		return
	}
	var req struct {
		RootCAID         string   `json:"root_ca_id"`
		RootPassphrase   string   `json:"root_passphrase"`
		Slug             string   `json:"slug"`
		CommonName       string   `json:"common_name"`
		Organization     string   `json:"organization"`
		OrgUnit          string   `json:"org_unit"`
		Country          string   `json:"country"`
		Locality         string   `json:"locality"`
		KeyAlgorithm     string   `json:"key_algorithm"`
		ValidityYears    int      `json:"validity_years"`
		PermittedDomains []string `json:"permitted_domains"`
		CustomCRLURLs    []string `json:"custom_crl_urls"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	opts := pki.CASubjectOptions{
		Country:       req.Country,
		OrgUnit:       req.OrgUnit,
		Locality:      req.Locality,
		CustomCRLURLs: req.CustomCRLURLs,
	}
	var (
		ca  *store.CertificateAuthority
		err error
	)
	if strings.TrimSpace(req.RootCAID) == "" {
		ca, err = p.PKI.CreateExternalSubCACSRWithOptions(scope, scope.TenantID, req.Slug, req.CommonName, req.Organization, req.KeyAlgorithm, opts)
	} else {
		ca, err = p.PKI.CreateIssuingSubCAWithOptions(scope, scope.TenantID, req.RootCAID, req.RootPassphrase, req.Slug, req.CommonName, req.Organization, req.KeyAlgorithm, req.ValidityYears, req.PermittedDomains, opts)
	}
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "pki.subca_created", "ca", ca.ID, map[string]string{"slug": ca.Slug, "type": ca.CAType})
	writeJSON(w, http.StatusCreated, scrubCA(ca))
}

func (p *Platform) handleUpdateCACRLURLs(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	id := r.PathValue("id")
	ca, err := p.Repo.GetCA(scope, id)
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	var req struct {
		CustomCRLURLs []string `json:"custom_crl_urls"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	var cleaned []string
	for _, u := range req.CustomCRLURLs {
		u = strings.TrimSpace(u)
		if u != "" {
			cleaned = append(cleaned, u)
		}
	}
	ca.CustomCRLURLs = cleaned
	if err := p.Repo.SaveCA(scope, ca); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "pki.ca_crl_urls_updated", "ca", ca.ID, map[string]any{"custom_crl_urls": cleaned})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, scrubCA(ca))
}

func (p *Platform) handleListCerts(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	writeJSON(w, http.StatusOK, scrubCerts(p.Repo.ListCertificates(scope)))
}

func (p *Platform) handleIssueInternalCert(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	if !p.Repo.IsInternalPKIEnabled() {
		p.fail(w, r, http.StatusServiceUnavailable, "msg.api.pki_module_disabled")
		return
	}
	var req struct {
		Name            string   `json:"name"`
		SubCAID         string   `json:"sub_ca_id"`
		Profile         string   `json:"profile"`
		CommonName      string   `json:"common_name"`
		SANDNS          []string `json:"san_dns"`
		SANIPs          []string `json:"san_ips"`
		SANEmails       []string `json:"san_emails"`
		SubjectOrg      string   `json:"subject_org"`
		SubjectOU       string   `json:"subject_ou"`
		SubjectCountry  string   `json:"subject_country"`
		SubjectLocality string   `json:"subject_locality"`
		Owner           string   `json:"owner"`
		Notes           string   `json:"notes"`
		KeyAlgorithm    string   `json:"key_algorithm"`
		ValidityDays    int      `json:"validity_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	cert, err := p.PKI.IssueCertificateWithOptions(scope, scope.TenantID, req.SubCAID, pki.IssueCertOptions{
		Name:            req.Name,
		Profile:         req.Profile,
		CommonName:      req.CommonName,
		SANDNS:          req.SANDNS,
		SANIPs:          req.SANIPs,
		SANEmails:       req.SANEmails,
		SubjectOrg:      req.SubjectOrg,
		SubjectOU:       req.SubjectOU,
		SubjectCountry:  req.SubjectCountry,
		SubjectLocality: req.SubjectLocality,
		Owner:           req.Owner,
		Notes:           req.Notes,
		KeyAlgorithm:    req.KeyAlgorithm,
		ValidityDays:    req.ValidityDays,
	})
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "cert.issued", "certificate", cert.ID, map[string]string{"cn": cert.CommonName, "profile": cert.Profile})
	writeJSON(w, http.StatusCreated, scrubCert(cert))
}

func (p *Platform) handleRevokeCert(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	certID := r.PathValue("id")
	var req struct {
		Reason int `json:"reason"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	cert, err := p.PKI.RevokeCertificate(scope, certID, req.Reason)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	// Sofort neue CRL generieren und an alle konfigurierten Drittsysteme (SFTP/S3/SMB/AD-CDP/Webhook) pushen!
	if cert.IssuingCAID != "" {
		if bundle, gErr := p.Revocation.RefreshCRL(cert.IssuingCAID); gErr == nil {
			_ = p.Publishers.PublishAll(r.Context(), scope, cert.IssuingCAID, bundle)
		}
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "cert.revoked", "certificate", cert.ID, map[string]any{"serial": cert.SerialNumber, "reason": req.Reason})
	writeJSON(w, http.StatusOK, scrubCert(cert))
}

func (p *Platform) handleCreateEAB(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		SubCAID            string   `json:"sub_ca_id"`
		Description        string   `json:"description"`
		AllowedDomains     []string `json:"allowed_domains"`
		AllowedCIDRs       []string `json:"allowed_cidrs"`
		AllowPreauthorized bool     `json:"allow_preauthorized"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	ca, err := p.Repo.GetCA(scope, req.SubCAID)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	tok, hmacB64, err := p.ACMEServer.CreateEABProvisionerToken(scope, scope.TenantID, ca.ID, req.Description, req.AllowedDomains, req.AllowedCIDRs, req.AllowPreauthorized)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "acme.eab_created", "eab_token", tok.ID, map[string]any{"kid": tok.KID, "domains": tok.AllowedDomains})
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":              tok.ID,
		"kid":             tok.KID,
		"hmac_key":        hmacB64,
		"allowed_domains": tok.AllowedDomains,
		"directory_url":   fmt.Sprintf("https://%s%s/acme/%s/directory", p.Cfg.BaseDomain, p.Cfg.EnrollListenAddr, ca.Slug),
	})
}

func (p *Platform) handleListTargets(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	writeJSON(w, http.StatusOK, scrubTargets(p.Repo.ListTargets(scope)))
}

func (p *Platform) handleCreateTarget(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Name           string          `json:"name"`
		ConnectorType  string          `json:"connector_type"`
		ExecutionMode  string          `json:"execution_mode"`
		AgentID        string          `json:"agent_id"`
		AssignedCertID string          `json:"assigned_cert_id"`
		Config         json.RawMessage `json:"config"`
		Credentials    json.RawMessage `json:"credentials"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	tenant, err := p.Repo.GetTenant(scope, scope.TenantID)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	tgID := store.NewUUID()
	var sealedCreds *acrypto.SealedBlob
	if len(req.Credentials) > 0 && string(req.Credentials) != "{}" {
		sealedCreds, err = p.Vault.SealTenantSecret(scope.TenantID, tenant.WrappedDEK, "target_cred", tgID, req.Credentials)
		if err != nil {
			p.failErr(w, r, http.StatusInternalServerError, err)
			return
		}
	}
	tg := &store.Target{
		ID:                tgID,
		TenantID:          scope.TenantID,
		Name:              req.Name,
		ConnectorType:     req.ConnectorType,
		ExecutionMode:     req.ExecutionMode,
		AgentID:           req.AgentID,
		ConfigJSON:        req.Config,
		CredentialsSealed: sealedCreds,
		AssignedCertID:    req.AssignedCertID,
		Enabled:           true,
	}
	if err := p.Repo.SaveTarget(scope, tg); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "target.created", "target", tg.ID, map[string]string{"type": tg.ConnectorType, "mode": tg.ExecutionMode})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusCreated, scrubTarget(tg))
}

func (p *Platform) handleDeployTarget(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	res, err := p.Deploy.DeployToTarget(r.Context(), scope, r.PathValue("id"))
	p.Repo.SyncAudit()
	if err != nil {
		p.failErr(w, r, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (p *Platform) handleMonitoringSummary(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	writeJSON(w, http.StatusOK, monitor.BuildMonitoringSummary(p.Repo, scope))
}

func (p *Platform) handlePrometheusMetrics(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	sum := monitor.BuildMonitoringSummary(p.Repo, scope)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = w.Write([]byte(monitor.RenderPrometheusMetrics(sum)))
}

func (p *Platform) handleLiveProbe(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Host               string `json:"host"`
		Port               int    `json:"port"`
		Protocol           string `json:"protocol"`
		SNI                string `json:"sni"`
		ExpectedThumbprint string `json:"expected_thumbprint"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	res, err := monitor.ProbeEndpoint(r.Context(), req.Host, req.Port, req.Protocol, req.SNI, req.ExpectedThumbprint)
	if err != nil {
		_, _ = p.Alerts.ReportProblem(r.Context(), scope, scope.TenantID, fmt.Sprintf("probe:%s:%d", req.Host, req.Port), "critical", "TLS-Endpunkt nicht erreichbar", err.Error())
		writeJSON(w, http.StatusOK, map[string]any{"probe": res, "error": err.Error()})
		return
	}
	if res.HealthState == "critical" {
		_, _ = p.Alerts.ReportProblem(r.Context(), scope, scope.TenantID, fmt.Sprintf("probe:%s:%d", req.Host, req.Port), "critical", "Kritischer Zertifikatsstatus auf "+req.Host, fmt.Sprintf("DaysLeft=%d Match=%v", res.DaysRemaining, res.ThumbprintMatches))
	} else {
		p.Alerts.ReportRecovery(r.Context(), scope, scope.TenantID, fmt.Sprintf("probe:%s:%d", req.Host, req.Port))
	}
	writeJSON(w, http.StatusOK, res)
}

func (p *Platform) handleListAudit(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	writeJSON(w, http.StatusOK, p.Audit.List(scope.TenantID, scope.IsSuperAdmin, 200))
}

func (p *Platform) handleVerifyAudit(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, _ store.AccessScope) {
	all := p.Audit.All()
	ok, count, err := audit.VerifyChain(all)
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":            ok,
		"verified_entries": count,
		"error":            errMsg,
		"verified_at":      time.Now().UTC(),
	})
}

// --- Enrollment / Agent Handlers (:8444) ---

func (p *Platform) handleAgentLeaseJobs(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("agentID")
	var hb struct {
		Version string `json:"version"`
		OSArch  string `json:"os_arch"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&hb)
	p.Repo.TouchAgentHeartbeat(agentID, hb.Version, hb.OSArch)

	jobs := p.Repo.LeaseAgentJobs(agentID)
	if jobs == nil {
		jobs = []*store.AgentJob{}
	}
	writeJSON(w, http.StatusOK, jobs)
}

func (p *Platform) handleAgentAckJob(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("agentID")
	jobID := r.PathValue("jobID")
	var req struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req)
	if err := p.Repo.CompleteAgentJob(agentID, jobID, req.Success, req.Message); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record("", "agent:"+agentID, r.RemoteAddr, "agent.job_ack", "agent_job", jobID, req)
	writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
}

// --- Read-Only CRL & OCSP Handlers (:8080) ---

func (p *Platform) handleServeCRL(w http.ResponseWriter, r *http.Request) {
	file := r.PathValue("file")
	var slug, ext string
	switch {
	case strings.HasSuffix(file, ".crl.pem"):
		slug = strings.TrimSuffix(file, ".crl.pem")
		ext = "pem"
	case strings.HasSuffix(file, ".crl.json"):
		slug = strings.TrimSuffix(file, ".crl.json")
		ext = "json"
	case strings.HasSuffix(file, ".crl.csv"):
		slug = strings.TrimSuffix(file, ".crl.csv")
		ext = "csv"
	case strings.HasSuffix(file, ".crl"):
		slug = strings.TrimSuffix(file, ".crl")
		ext = "der"
	default:
		http.NotFound(w, r)
		return
	}

	bundle, err := p.Revocation.GenerateCRL(slug)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	switch ext {
	case "pem":
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, _ = w.Write(bundle.PEM)
	case "json":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(bundle.JSON)
	case "csv":
		w.Header().Set("Content-Type", "text/csv")
		_, _ = w.Write(bundle.CSV)
	default:
		w.Header().Set("Content-Type", "application/pkix-crl")
		_, _ = w.Write(bundle.DER)
	}
}

func (p *Platform) handleServeOCSPPost(w http.ResponseWriter, r *http.Request) {
	reqDER, err := io.ReadAll(io.LimitReader(r.Body, 16*1024))
	if err != nil {
		http.Error(w, "bad ocsp request", http.StatusBadRequest)
		return
	}
	respDER, err := p.Revocation.HandleOCSPRequest(r.PathValue("caSlug"), reqDER)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/ocsp-response")
	_, _ = w.Write(respDER)
}

func (p *Platform) handleServeOCSPGet(w http.ResponseWriter, r *http.Request) {
	reqDER, err := base64.StdEncoding.DecodeString(r.PathValue("reqB64"))
	if err != nil {
		http.Error(w, "bad base64 ocsp request", http.StatusBadRequest)
		return
	}
	respDER, err := p.Revocation.HandleOCSPRequest(r.PathValue("caSlug"), reqDER)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/ocsp-response")
	_, _ = w.Write(respDER)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// fail beantwortet die Anfrage mit einem lokalisierten Fehler (Sprache aus Accept-Language) und stabilem Code.
func (p *Platform) fail(w http.ResponseWriter, r *http.Request, status int, key string, args ...any) {
	writeJSON(w, status, map[string]string{"error": i18n.T(i18n.FromRequest(r), key, args...), "code": key})
}

// failErr gibt einen Fehler lokalisiert aus: lokalisierbare Fehler (i18n.Error) werden übersetzt, fremde Fehler unverändert.
func (p *Platform) failErr(w http.ResponseWriter, r *http.Request, status int, err error) {
	code := i18n.Key(err)
	if code == "" {
		code = "error"
	}
	writeJSON(w, status, map[string]string{"error": i18n.Message(i18n.FromRequest(r), err), "code": code})
}

// msg liefert einen lokalisierten Text für Erfolgsmeldungen.
func msg(r *http.Request, key string, args ...any) string {
	return i18n.T(i18n.FromRequest(r), key, args...)
}
