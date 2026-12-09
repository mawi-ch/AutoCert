package api

import (
	"net/http"
	"sync"

	"github.com/mawi-ch/AutoCert/internal/acmeclient"
	"github.com/mawi-ch/AutoCert/internal/acmeserver"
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

// Platform bündelt alle Subsysteme und erzeugt die fünf strikt voneinander isolierten HTTP-Handler:
// 1. AdminHandler (:8443 HTTPS)  -> Web-UI & Admin/CLI REST-API (mit IP-Allowlist, Auth/MFA & RBAC)
// 2. EnrollHandler (:8444 HTTPS) -> Interner RFC-8555 ACME-Server & Public-ACME-Proxy
// 3. WinCAHandler (:8445 HTTPS)  -> Optionales Windows CEP/CES (GPO Auto-Enrollment)
// 4. AgentHandler (:8446 HTTPS)  -> Agent/Site-Relay API (mTLS Pflicht)
// 5. CRLHandler (:8080 HTTP)     -> Read-Only RFC-5280 CRL (DER/PEM/JSON/CSV) & RFC-6960 OCSP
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

	jobs        acmeJobs // öffentliche ACME-Bestellungen und DNS-01-Tests im Hintergrund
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
	mux.HandleFunc("GET /api/v1/auth/entra/callback", p.handleEntraCallback)
	mux.HandleFunc("POST /api/v1/auth/sso/exchange", p.handleSSOExchange)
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
	mux.HandleFunc("GET /api/v1/system/modules", p.withSession(p.handleGetModules))
	mux.HandleFunc("POST /api/v1/system/modules", p.withSession(p.handleToggleModules))
	mux.HandleFunc("POST /api/v1/system/encryption", p.withSession(p.handleToggleDBEncryption))
	mux.HandleFunc("POST /api/v1/system/backup/download", p.withSession(p.handleBackupDownload))
	mux.HandleFunc("GET /api/v1/modules", p.withSession(p.handleListModules))
	mux.HandleFunc("POST /api/v1/modules/upload", p.withSession(p.handleUploadModule))
	mux.HandleFunc("POST /api/v1/modules/import", p.withSession(p.handleImportModule))
	mux.HandleFunc("POST /api/v1/modules/keys", p.withSession(p.handleAddModuleKey))
	mux.HandleFunc("DELETE /api/v1/modules/keys/{id}", p.withSession(p.handleDeleteModuleKey))
	mux.HandleFunc("POST /api/v1/modules/{id}/activate", p.withSession(p.handleActivateModule))
	mux.HandleFunc("POST /api/v1/modules/{id}/deactivate", p.withSession(p.handleDeactivateModule))
	mux.HandleFunc("DELETE /api/v1/modules/{id}", p.withSession(p.handleDeleteModule))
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
	mux.HandleFunc("PUT /api/v1/pki/cas/{id}/acme-access", p.withAuth(auth.PermManagePKI, p.handleUpdateCAACMEAccess))
	mux.HandleFunc("POST /api/v1/pki/cas/{id}/activate", p.withAuth(auth.PermManagePKI, p.handleActivateExternalSubCA))

	// Öffentliche ACME-Accounts & Schweizer/DACH DNS-01 Provider (0.3.0-alpha)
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
	mux.HandleFunc("DELETE /api/v1/acme/accounts/{id}", p.withAuth(auth.PermManagePKI, p.handleDeleteACMEAccount))

	mux.HandleFunc("GET /api/v1/certificates", p.withAuth(auth.PermReadTenant, p.handleListCerts))
	mux.HandleFunc("GET /api/v1/certificates/{id}", p.withAuth(auth.PermReadTenant, p.handleGetCertificateDetail))
	mux.HandleFunc("GET /api/v1/certificates/{id}/inspect", p.withAuth(auth.PermReadTenant, p.handleInspectCertificate))
	mux.HandleFunc("PATCH /api/v1/certificates/{id}", p.withAuth(auth.PermIssueCert, p.handleUpdateCertificateMetadata))
	mux.HandleFunc("POST /api/v1/certificates/public", p.withAuth(auth.PermIssueCert, p.handleOrderPublicCertificate))
	mux.HandleFunc("POST /api/v1/certificates/internal", p.withAuth(auth.PermIssueCert, p.handleIssueInternalCert))
	mux.HandleFunc("POST /api/v1/certificates/import", p.withAuth(auth.PermIssueCert, p.handleImportCertificate))
	mux.HandleFunc("POST /api/v1/certificates/{id}/export", p.withAuth(auth.PermReadTenant, p.handleExportCertificate))
	mux.HandleFunc("POST /api/v1/certificates/{id}/revoke", p.withAuth(auth.PermRevokeCert, p.handleRevokeCert))
	mux.HandleFunc("POST /api/v1/certificates/{id}/renew", p.withAuth(auth.PermIssueCert, p.handleRenewCertificate))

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
	mux.HandleFunc("GET /ca/{file}", p.handleServeCACert)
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
