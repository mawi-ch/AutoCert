package api

import (
	"context"
	"net/http"
	"sync"

	"github.com/mawi-ch/AutoCert/internal/acmeclient"
	"github.com/mawi-ch/AutoCert/internal/acmeserver"
	"github.com/mawi-ch/AutoCert/internal/agentrelease"
	"github.com/mawi-ch/AutoCert/internal/applog"
	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/config"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/deploy"
	"github.com/mawi-ch/AutoCert/internal/monitor"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/revocation"
	"github.com/mawi-ch/AutoCert/internal/scheduler"
	"github.com/mawi-ch/AutoCert/internal/store"
	"github.com/mawi-ch/AutoCert/internal/ui"
	"github.com/mawi-ch/AutoCert/internal/version"
)

// Platform bundles all subsystems and creates the five strictly isolated HTTP handlers:
// 1. AdminHandler (:8443 HTTPS)  -> web UI & admin/CLI REST API (with IP allowlist, auth/MFA & RBAC)
// 2. EnrollHandler (:8444 HTTPS) -> internal RFC 8555 ACME server & public ACME proxy
// 3. WinCAHandler (:8445 HTTPS)  -> optional Windows CEP/CES (GPO auto-enrollment)
// 4. AgentHandler (:8446 HTTPS)  -> agent/site relay API (mTLS required)
// 5. CRLHandler (:8080 HTTP)     -> read-only RFC 5280 CRL (DER/PEM/JSON/CSV) & RFC 6960 OCSP
type Platform struct {
	Cfg        *config.ServerConfig
	Vault      *acrypto.EnvelopeVault
	Repo       *store.Repository
	Audit      *audit.Logger
	AppLog     *applog.Buffer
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
	// AgentReleases provides the signed agent binaries for automatic updates (nil: updates disabled).
	AgentReleases *agentrelease.Store

	cfgMu       sync.RWMutex
	jobs        acmeJobs // public ACME orders and DNS-01 tests in the background
	limiterOnce sync.Once
	limiter     *auth.RateLimiter
}

// SetBaseContext sets the parent context for background ACME jobs so server shutdown cancels in-flight work.
func (p *Platform) SetBaseContext(ctx context.Context) {
	p.jobs.setBaseContext(ctx)
}

// rateLimiter returns the limiter shared by all listeners (rate from the system setting, changeable at runtime).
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

// BuildAdminHandler creates the handler exclusively for port 8443 (IP allowlist + SecurityHeaders).
func (p *Platform) BuildAdminHandler() http.Handler {
	mux := http.NewServeMux()

	// Unauthenticated login endpoints (protected by IP allowlist + brute-force guard)
	mux.HandleFunc("POST /api/v1/auth/login", p.handleLogin)
	mux.HandleFunc("GET /api/v1/auth/sso/providers", p.handlePublicSSOProviders)
	mux.HandleFunc("GET /api/v1/auth/entra/login", p.handleEntraLoginURL)
	mux.HandleFunc("GET /api/v1/auth/entra/callback", p.handleEntraCallback)
	mux.HandleFunc("POST /api/v1/auth/sso/exchange", p.handleSSOExchange)
	mux.HandleFunc("GET /api/v1/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "listener": "admin-8443", "version": version.Version})
	})

	// Session, account, MFA, SSO & system endpoints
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
	mux.HandleFunc("POST /api/v1/auth/mfa/recovery-codes", p.withSession(p.handleMFARecoveryCodes))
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
	mux.HandleFunc("GET /api/v1/system/logs", p.withSession(p.handleGetSystemLogs))
	mux.HandleFunc("POST /api/v1/system/logs/clear", p.withSession(p.handleClearSystemLogs))
	mux.HandleFunc("GET /api/v1/system/modules", p.withSession(p.handleGetModules))
	mux.HandleFunc("POST /api/v1/system/modules", p.withSession(p.handleToggleModules))
	mux.HandleFunc("POST /api/v1/system/encryption", p.withSession(p.handleToggleDBEncryption))
	mux.HandleFunc("POST /api/v1/system/backup/download", p.withSession(p.handleBackupDownload))
	mux.HandleFunc("GET /api/v1/system/agent-release", p.withSession(p.handleAgentReleaseStatus))
	mux.HandleFunc("POST /api/v1/system/agent-release/fetch", p.withSession(p.handleAgentReleaseFetch))
	mux.HandleFunc("POST "+AgentReleaseImportPath, p.withSession(p.handleAgentReleaseImport))
	mux.HandleFunc("GET /api/v1/modules", p.withSession(p.handleListModules))
	mux.HandleFunc("POST /api/v1/modules/upload", p.withSession(p.handleUploadModule))
	mux.HandleFunc("POST /api/v1/modules/import", p.withSession(p.handleImportModule))
	mux.HandleFunc("GET /api/v1/modules/catalog", p.withSession(p.handleGetModuleCatalog))
	mux.HandleFunc("PUT /api/v1/modules/catalog", p.withSession(p.handleSetModuleCatalogURL))
	mux.HandleFunc("POST /api/v1/modules/catalog/update-all", p.withSession(p.handleUpdateAllCatalogModules))
	mux.HandleFunc("POST /api/v1/modules/catalog/{id}/install", p.withSession(p.handleInstallCatalogModule))
	mux.HandleFunc("POST /api/v1/modules/activate-pending", p.withSession(p.handleActivatePendingModules))
	mux.HandleFunc("POST /api/v1/modules/keys", p.withSession(p.handleAddModuleKey))
	mux.HandleFunc("DELETE /api/v1/modules/keys/{id}", p.withSession(p.handleDeleteModuleKey))
	mux.HandleFunc("POST /api/v1/modules/{id}/activate", p.withSession(p.handleActivateModule))
	mux.HandleFunc("POST /api/v1/modules/{id}/deactivate", p.withSession(p.handleDeactivateModule))
	mux.HandleFunc("DELETE /api/v1/modules/{id}", p.withSession(p.handleDeleteModule))
	mux.HandleFunc("GET /api/v1/network/firewall-rules", p.withAuth(auth.PermReadTenant, p.handleGetFirewallRules))

	mux.HandleFunc("GET /api/v1/ad/enrollment/config", p.withSession(p.handleGetADEnrollmentConfig))
	mux.HandleFunc("PUT /api/v1/ad/enrollment/config", p.withAuth(auth.PermManagePKI, p.handleSaveADEnrollmentConfig))
	mux.HandleFunc("GET /api/v1/ad/enrollment/gpo-script", p.withSession(p.handleDownloadGPOScript))

	// Authenticated multi-tenant admin & CLI endpoints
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
	mux.HandleFunc("GET /api/v1/pki/cas/{id}/inspect", p.withAuth(auth.PermReadTenant, p.handleInspectCA))
	mux.HandleFunc("POST /api/v1/pki/root-ca", p.withAuth(auth.PermManagePKI, p.handleCreateRootCA))
	mux.HandleFunc("POST /api/v1/pki/sub-ca", p.withAuth(auth.PermManagePKI, p.handleCreateSubCA))
	mux.HandleFunc("PUT /api/v1/pki/cas/{id}/crl-urls", p.withAuth(auth.PermManagePKI, p.handleUpdateCACRLURLs))
	mux.HandleFunc("PUT /api/v1/pki/cas/{id}/acme-access", p.withAuth(auth.PermManagePKI, p.handleUpdateCAACMEAccess))
	mux.HandleFunc("POST /api/v1/pki/cas/{id}/activate", p.withAuth(auth.PermManagePKI, p.handleActivateExternalSubCA))
	mux.HandleFunc("POST /api/v1/pki/cas/{id}/revoke", p.withAuth(auth.PermManagePKI, p.handleRevokeSubCA))
	mux.HandleFunc("POST /api/v1/pki/cas/{id}/refresh-root-crl", p.withAuth(auth.PermManagePKI, p.handleRefreshRootCRL))
	mux.HandleFunc("POST /api/v1/pki/cas/{id}/ocsp-responder", p.withAuth(auth.PermManagePKI, p.handleIssueDelegatedOCSPResponder))

	// Public ACME accounts & Swiss/DACH DNS-01 providers (0.3.0-alpha)
	mux.HandleFunc("GET /api/v1/dns-providers/templates", p.withSession(p.handleListDNSTemplates))
	mux.HandleFunc("GET /api/v1/dns-providers", p.withAuth(auth.PermReadTenant, p.handleListDNSProviders))
	mux.HandleFunc("POST /api/v1/dns-providers", p.withAuth(auth.PermManagePKI, p.handleCreateDNSProvider))
	mux.HandleFunc("DELETE /api/v1/dns-providers/{id}", p.withAuth(auth.PermManagePKI, p.handleDeleteDNSProvider))
	mux.HandleFunc("PUT /api/v1/dns-providers/{id}", p.withAuth(auth.PermManagePKI, p.handleUpdateDNSProvider))
	mux.HandleFunc("POST /api/v1/dns-providers/{id}/test", p.withAuth(auth.PermManagePKI, p.handleTestDNSProvider))
	mux.HandleFunc("GET /api/v1/acme-jobs", p.withAuth(auth.PermReadTenant, p.handleListACMEJobs))
	mux.HandleFunc("GET /api/v1/acme-jobs/{id}", p.withAuth(auth.PermReadTenant, p.handleGetACMEJob))
	mux.HandleFunc("PUT /api/v1/dns-providers/{id}/acme-access", p.withAuth(auth.PermManagePKI, p.handleUpdateDNSProviderACMEAccess))
	mux.HandleFunc("POST /api/v1/dns-providers/check-cname", p.withAuth(auth.PermReadTenant, p.handleCheckCNAMEDelegation))
	mux.HandleFunc("POST /api/v1/dns-check", p.withAuth(auth.PermReadTenant, p.handleDNSCheck))

	mux.HandleFunc("GET /api/v1/acme/accounts", p.withAuth(auth.PermReadTenant, p.handleListACMEAccounts))
	mux.HandleFunc("POST /api/v1/acme/accounts", p.withAuth(auth.PermManagePKI, p.handleCreateACMEAccount))
	mux.HandleFunc("GET /api/v1/acme/accounts/{id}/profiles", p.withAuth(auth.PermReadTenant, p.handleListACMEAccountProfiles))
	mux.HandleFunc("DELETE /api/v1/acme/accounts/{id}", p.withAuth(auth.PermManagePKI, p.handleDeleteACMEAccount))

	mux.HandleFunc("GET /api/v1/certificates", p.withAuth(auth.PermReadTenant, p.handleListCerts))
	mux.HandleFunc("GET /api/v1/certificates/{id}", p.withAuth(auth.PermReadTenant, p.handleGetCertificateDetail))
	mux.HandleFunc("GET /api/v1/certificates/{id}/inspect", p.withAuth(auth.PermReadTenant, p.handleInspectCertificate))
	mux.HandleFunc("GET /api/v1/certificates/{id}/events", p.withAuth(auth.PermReadTenant, p.handleCertificateEvents))
	mux.HandleFunc("PATCH /api/v1/certificates/{id}", p.withAuth(auth.PermIssueCert, p.handleUpdateCertificateMetadata))
	mux.HandleFunc("POST /api/v1/certificates/public", p.withAuth(auth.PermIssueCert, p.handleOrderPublicCertificate))
	mux.HandleFunc("POST /api/v1/certificates/internal", p.withAuth(auth.PermIssueCert, p.handleIssueInternalCert))
	mux.HandleFunc("POST /api/v1/certificates/internal/csr", p.withAuth(auth.PermIssueCert, p.handleSignInternalCSR))
	mux.HandleFunc("POST /api/v1/certificates/import", p.withAuth(auth.PermIssueCert, p.handleImportCertificate))
	mux.HandleFunc("POST /api/v1/certificates/{id}/export", p.withAuth(auth.PermReadTenant, p.handleExportCertificate))
	mux.HandleFunc("POST /api/v1/certificates/{id}/revoke", p.withAuth(auth.PermRevokeCert, p.handleRevokeCert))
	mux.HandleFunc("POST /api/v1/certificates/{id}/renew", p.withAuth(auth.PermIssueCert, p.handleRenewCertificate))

	mux.HandleFunc("GET /api/v1/acme/eab", p.withAuth(auth.PermReadTenant, p.handleListEABTokens))
	mux.HandleFunc("POST /api/v1/acme/eab", p.withAuth(auth.PermManagePKI, p.handleCreateEAB))
	mux.HandleFunc("DELETE /api/v1/acme/eab/{id}", p.withAuth(auth.PermManagePKI, p.handleRevokeEABToken))
	mux.HandleFunc("GET /api/v1/est-profiles", p.withAuth(auth.PermReadTenant, p.handleListESTProfiles))
	mux.HandleFunc("POST /api/v1/est-profiles", p.withAuth(auth.PermManagePKI, p.handleCreateESTProfile))
	mux.HandleFunc("DELETE /api/v1/est-profiles/{id}", p.withAuth(auth.PermManagePKI, p.handleDeleteESTProfile))

	mux.HandleFunc("GET /api/v1/crl-publishers", p.withAuth(auth.PermReadTenant, p.handleListCRLPublishers))
	mux.HandleFunc("POST /api/v1/crl-publishers", p.withAuth(auth.PermManagePKI, p.handleCreateCRLPublisher))
	mux.HandleFunc("POST /api/v1/crl-publishers/{id}/publish", p.withAuth(auth.PermManagePKI, p.handlePublishCRLNow))
	mux.HandleFunc("DELETE /api/v1/crl-publishers/{id}", p.withAuth(auth.PermManagePKI, p.handleDeleteCRLPublisher))

	mux.HandleFunc("GET /api/v1/targets/templates", p.withSession(p.handleListTargetTemplates))
	mux.HandleFunc("GET /api/v1/targets", p.withAuth(auth.PermReadTenant, p.handleListTargets))
	// Creating a target decides where private keys are sent: requires the key export permission.
	mux.HandleFunc("POST /api/v1/targets", p.withAuth(auth.PermExportKey, p.handleCreateTarget))
	mux.HandleFunc("PUT /api/v1/targets/{id}/assign", p.withAuth(auth.PermDeployTarget, p.handleAssignTargetCert))
	mux.HandleFunc("POST /api/v1/targets/{id}/deploy", p.withAuth(auth.PermDeployTarget, p.handleDeployTarget))
	mux.HandleFunc("PUT /api/v1/targets/{id}", p.withAuth(auth.PermExportKey, p.handleUpdateTarget))
	mux.HandleFunc("DELETE /api/v1/targets/{id}", p.withAuth(auth.PermDeployTarget, p.handleDeleteTarget))

	mux.HandleFunc("GET /api/v1/agents", p.withAuth(auth.PermReadTenant, p.handleListAgents))
	mux.HandleFunc("POST /api/v1/agents", p.withAuth(auth.PermManagePKI, p.handleCreateAgent))
	mux.HandleFunc("DELETE /api/v1/agents/{id}", p.withAuth(auth.PermManagePKI, p.handleDeleteAgent))
	mux.HandleFunc("POST /api/v1/agents/{id}/update", p.withAuth(auth.PermManagePKI, p.handleUpdateAgent))
	mux.HandleFunc("POST /api/v1/agents/update-all", p.withAuth(auth.PermManagePKI, p.handleUpdateAllAgents))
	mux.HandleFunc("GET /api/v1/agent-updates", p.withAuth(auth.PermReadTenant, p.handleGetAgentUpdateSettings))
	mux.HandleFunc("PUT /api/v1/agent-updates", p.withAuth(auth.PermManagePKI, p.handleSetAgentUpdateSettings))
	mux.HandleFunc("POST /api/v1/agents/{id}/iis-sites", p.withAuth(auth.PermExportKey, p.handleListIISSites))
	mux.HandleFunc("GET /api/v1/agents/releases/{file}", p.withSession(func(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims) {
		p.handleDownloadAgentBinary(w, r)
	}))

	mux.HandleFunc("GET /api/v1/monitoring/summary", p.withAuth(auth.PermReadTenant, p.handleMonitoringSummary))
	mux.HandleFunc("GET /api/v1/metrics", p.withAuth(auth.PermReadTenant, p.handlePrometheusMetrics))
	mux.HandleFunc("POST /api/v1/monitoring/probe", p.withAuth(auth.PermProbe, p.handleLiveProbe))
	mux.HandleFunc("GET /api/v1/monitoring/endpoints", p.withAuth(auth.PermReadTenant, p.handleListEndpoints))
	mux.HandleFunc("POST /api/v1/monitoring/endpoints", p.withAuth(auth.PermManagePKI, p.handleCreateEndpoint))
	mux.HandleFunc("POST /api/v1/monitoring/endpoints/{id}/check", p.withAuth(auth.PermProbe, p.handleCheckEndpoint))
	mux.HandleFunc("DELETE /api/v1/monitoring/endpoints/{id}", p.withAuth(auth.PermManagePKI, p.handleDeleteEndpoint))
	mux.HandleFunc("GET /api/v1/monitoring/incidents", p.withAuth(auth.PermReadTenant, p.handleListIncidents))
	mux.HandleFunc("POST /api/v1/monitoring/incidents/{id}/resolve", p.withAuth(auth.PermManagePKI, p.handleResolveIncident))
	mux.HandleFunc("GET /api/v1/monitoring/alerts/config", p.withAuth(auth.PermReadTenant, p.handleGetAlertConfig))
	mux.HandleFunc("PUT /api/v1/monitoring/alerts/config", p.withAuth(auth.PermManagePKI, p.handleSaveAlertConfig))
	mux.HandleFunc("POST /api/v1/monitoring/alerts/test", p.withAuth(auth.PermManagePKI, p.handleSendTestAlert))

	mux.HandleFunc("GET /api/v1/audit", p.withAuth(auth.PermVerifyAudit, p.handleListAudit))
	mux.HandleFunc("GET /api/v1/audit/verify", p.withAuth(auth.PermVerifyAudit, p.handleVerifyAudit))
	mux.HandleFunc("GET /api/v1/audit/archive", p.withAuth(auth.PermVerifyAudit, p.handleExportAuditArchive))
	mux.HandleFunc("POST /api/v1/audit/archive", p.withAuth(auth.PermVerifyAudit, p.handleArchiveAudit))

	// Eingebettetes Web-UI (React/SPA via embed.FS)
	mux.Handle("/", ui.Handler())

	secured := auth.SecurityHeadersMiddlewareWithOptions(func() bool {
		if p.Repo == nil {
			return true
		}
		v := p.Repo.GetSystemSettings(p.defaultSystemSettings()).HSTSIncludeSubDomains
		return v == nil || *v
	}, mux)
	return p.dynamicIPAllowlistMiddleware("admin", secured)
}

// BuildEnrollmentHandler creates the strictly separate handler for port 8444 (internal & public proxy ACME server).
func (p *Platform) BuildEnrollmentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/acme/", p.ACMEServer)
	mux.HandleFunc("GET /.well-known/est/{label}/cacerts", p.handleESTCACerts)
	mux.HandleFunc("GET /.well-known/est/{label}/csrattrs", p.handleESTCSRAttrs)
	mux.HandleFunc("POST /.well-known/est/{label}/simpleenroll", p.handleESTEnroll)
	mux.HandleFunc("POST /.well-known/est/{label}/simplereenroll", p.handleESTEnroll)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "listener": "acme-8444"})
	})
	return p.dynamicIPAllowlistMiddleware("acme", nosniffMiddleware(mux))
}

// BuildAgentHandler creates the strictly separate 5th listener exclusively for port 8446 (AutoCert agent & site relay mTLS).
func (p *Platform) BuildAgentHandler() http.Handler {
	mux := http.NewServeMux()
	// All agent routes require a valid mTLS client certificate bound to the agentID.
	mux.HandleFunc("GET /agent/v1/{agentID}/ping", p.withAgentMTLS(p.handleAgentPing))
	mux.HandleFunc("POST /agent/v1/{agentID}/jobs", p.withAgentMTLS(p.handleAgentLeaseJobs))
	mux.HandleFunc("POST /agent/v1/{agentID}/jobs/{jobID}/ack", p.withAgentMTLS(p.handleAgentAckJob))
	mux.HandleFunc("POST /agent/v1/{agentID}/renew", p.withAgentMTLS(p.handleAgentRenewMTLS))
	mux.HandleFunc("GET /agent/v1/{agentID}/trust", p.withAgentMTLS(p.handleAgentTrustBundle))
	mux.HandleFunc("GET /agent/v1/{agentID}/release/{file}", p.withAgentMTLS(p.handleAgentReleaseDownload))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "listener": "agent-8446"})
	})
	return p.dynamicIPAllowlistMiddleware("agent", nosniffMiddleware(mux))
}

// BuildPublicPKIHandler creates the read-only plain HTTP handler for port 8080 (RFC 5280 CRL & RFC 6960 OCSP).
func (p *Platform) BuildPublicPKIHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /crl/{file}", p.handleServeCRL)
	mux.HandleFunc("GET /ca/{file}", p.handleServeCACert)
	mux.HandleFunc("POST /ocsp/{caSlug}", p.handleServeOCSPPost)
	mux.HandleFunc("GET /ocsp/{caSlug}/{reqB64...}", p.handleServeOCSPGet)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "listener": "crl-ocsp-8080"})
	})
	return p.dynamicIPAllowlistMiddleware("crl", nosniffMiddleware(mux))
}

// BuildWinCAHandler creates the modular 4th listener exclusively for port 8445
// (Windows CA / AD auto-enrollment: MS-XCEP, MS-WSTEP & GPO enrollment).
func (p *Platform) BuildWinCAHandler() http.Handler {
	if p.CEPCES == nil {
		return nosniffMiddleware(http.NotFoundHandler())
	}
	return p.dynamicIPAllowlistMiddleware("winca", nosniffMiddleware(p.CEPCES.Handler()))
}

// --- Admin Handlers ---
