package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/mawi-ch/AutoCert/internal/acmeclient"
	"github.com/mawi-ch/AutoCert/internal/acmeserver"
	"github.com/mawi-ch/AutoCert/internal/agentrelease"
	"github.com/mawi-ch/AutoCert/internal/api"
	"github.com/mawi-ch/AutoCert/internal/applog"
	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/config"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/deploy"
	"github.com/mawi-ch/AutoCert/internal/deploy/connectors"
	"github.com/mawi-ch/AutoCert/internal/monitor"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/revocation"
	"github.com/mawi-ch/AutoCert/internal/scheduler"
	"github.com/mawi-ch/AutoCert/internal/store"
	"github.com/mawi-ch/AutoCert/internal/updater"
	"github.com/mawi-ch/AutoCert/internal/version"
)

// maxRequestBody limits request bodies on all listeners (protection against memory exhaustion); certificate/PFX imports are much smaller.
const maxRequestBody = 8 << 20

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "--healthcheck" {
		os.Exit(runHealthcheck())
	}
	if len(os.Args) >= 3 && os.Args[1] == "--service" {
		if err := handleServiceCommand(os.Args[2]); err != nil {
			log.Fatalf("service command failed: %v", err)
		}
		return
	}
	if isWindowsService() {
		if err := runAsWindowsService(runServer); err != nil {
			log.Fatalf("Windows service error: %v", err)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	runServer(ctx)
}

func runHealthcheck() int {
	addr := os.Getenv("AUTOCERT_CRL_LISTEN_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		port = "8080"
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func runServer(ctx context.Context) {
	appLog := applog.New(2000)
	log.SetOutput(io.MultiWriter(os.Stderr, appLog.Writer()))
	log.Printf("starting AutoCert Server %s ...", version.Version)

	cfg, err := config.LoadServerConfig()
	if err != nil {
		log.Fatalf("Konfigurationsfehler: %v", err)
	}

	masterKEK, err := config.LoadOrInitMasterKey(cfg.MasterKeyFile, true)
	if err != nil {
		log.Fatalf("vault master key error: %v", err)
	}
	vault, err := acrypto.NewConfigurableEnvelopeVault(masterKEK, cfg.DBEncryptionEnabled)
	if err != nil {
		log.Fatalf("EnvelopeVault error: %v", err)
	}

	repo, err := store.NewRepository(vault, cfg.DataDir)
	if err != nil {
		log.Fatalf("repository error: %v", err)
	}

	auditLog := audit.NewLogger(cfg.SyslogAddr, cfg.SyslogFormat)
	auditLog.SetMACKey(deriveAuditMACKey(masterKEK))

	// Embedded pure-Go SQLite (WAL) for Docker and native operation on Windows & Linux.
	sqlitePath := os.Getenv("AUTOCERT_SQLITE_PATH")
	if sqlitePath == "" {
		sqlitePath = filepath.Join(cfg.DataDir, "autocert.db")
	}
	sqCtx, sqCancel := context.WithTimeout(context.Background(), 15*time.Second)
	sqBackend, err := store.NewSQLiteBackend(sqCtx, sqlitePath)
	sqCancel()
	if err != nil {
		log.Fatalf("SQLite connection error (%s): %v", sqlitePath, err)
	}
	defer sqBackend.Close()

	attachCtx, attachCancel := context.WithTimeout(context.Background(), 15*time.Second)
	if err := repo.AttachBackend(attachCtx, sqBackend, "sqlite", auditLog); err != nil {
		attachCancel()
		log.Fatalf("SQLite state initialization failed: %v", err)
	}
	attachCancel()
	log.Printf("[SQLite WAL] connected to %s (DB field encryption active=%v)", sqlitePath, vault.IsEncryptionEnabled())

	if err := bootstrapInitialAdminAndTenant(cfg, repo, auditLog); err != nil {
		log.Fatalf("bootstrap error: %v", err)
	}

	if cfg.WinCAEnabled && !repo.IsWinCAEnabled() {
		_ = repo.SetWinCAEnabled(store.AccessScope{IsSuperAdmin: true, Actor: "env"}, true)
	}
	persistedSys := repo.GetSystemSettings(store.SystemRuntimeSettings{
		PublicACMEEnabled:        true,
		InternalPKIEnabled:       true,
		WinCAEnabled:             repo.IsWinCAEnabled(),
		AdminListenAddr:          cfg.AdminListenAddr,
		EnrollListenAddr:         cfg.EnrollListenAddr,
		CRLListenAddr:            cfg.CRLListenAddr,
		WinCAListenAddr:          cfg.WinCAListenAddr,
		AgentListenAddr:          cfg.AgentListenAddr,
		BaseDomain:               cfg.BaseDomain,
		PublicCRLBaseURL:         cfg.PublicCRLBaseURL,
		RateLimitRPS:             cfg.RateLimitRPS,
		BruteforceMaxAttempts:    cfg.BruteforceMaxAttempts,
		BruteforceLockoutMinutes: cfg.BruteforceLockoutMinutes,
		BackupScheduleHours:      cfg.BackupScheduleHours,
		BackupRetentionDays:      cfg.BackupRetentionDays,
	})
	cfg.AdminListenAddr = persistedSys.AdminListenAddr
	cfg.EnrollListenAddr = persistedSys.EnrollListenAddr
	cfg.CRLListenAddr = persistedSys.CRLListenAddr
	cfg.WinCAListenAddr = persistedSys.WinCAListenAddr
	if persistedSys.AgentListenAddr != "" {
		cfg.AgentListenAddr = persistedSys.AgentListenAddr
	}
	cfg.BaseDomain = persistedSys.BaseDomain
	cfg.PublicCRLBaseURL = persistedSys.PublicCRLBaseURL
	// After the stored settings: the server address set in the GUI must be in the TLS certificate.
	if err := ensureServerTLSCert(cfg.TLSCertFile, cfg.TLSKeyFile, cfg.BaseDomain); err != nil {
		log.Fatalf("TLS bootstrap error: %v", err)
	}
	cfg.WinCAEnabled = persistedSys.WinCAEnabled
	if persistedSys.RateLimitRPS > 0 {
		cfg.RateLimitRPS = persistedSys.RateLimitRPS
	}
	if persistedSys.BruteforceMaxAttempts > 0 {
		cfg.BruteforceMaxAttempts = persistedSys.BruteforceMaxAttempts
	}
	if persistedSys.BruteforceLockoutMinutes > 0 {
		cfg.BruteforceLockoutMinutes = persistedSys.BruteforceLockoutMinutes
	}
	if persistedSys.BackupScheduleHours > 0 {
		cfg.BackupScheduleHours = persistedSys.BackupScheduleHours
	}
	if persistedSys.BackupRetentionDays > 0 {
		cfg.BackupRetentionDays = persistedSys.BackupRetentionDays
	}

	pkiEngine := pki.NewEngine(repo, vault, cfg.PublicCRLBaseURL)
	revSvc := revocation.NewService(repo, pkiEngine)
	pubDisp := revocation.NewPublisherDispatcher(repo, vault)
	enrollBase := fmt.Sprintf("https://%s%s", cfg.BaseDomain, cfg.EnrollListenAddr)
	winCABase := fmt.Sprintf("https://%s%s", cfg.BaseDomain, cfg.WinCAListenAddr)
	authMgr := auth.NewManager(masterKEK, repo, vault)
	authMgr.SetRequireAdminMFA(cfg.RequireAdminMFA)
	bruteforce := auth.NewBruteforceGuard(cfg.BruteforceMaxAttempts, cfg.BruteforceLockoutMinutes)
	intACME := acmeserver.NewServer(enrollBase, repo, vault, pkiEngine, auditLog)
	cepCES := acmeserver.NewCEPCESHandler(winCABase, repo, pkiEngine, authMgr, auditLog)
	cepCES.SetBruteforceGuard(bruteforce)
	pubACME := acmeclient.NewManager(repo, vault)
	intACME.SetPublicProxyFunc(func(pCtx context.Context, tenantID, dnsProviderID, acmeAccountID string, csr *x509.CertificateRequest) (string, error) {
		super := store.AccessScope{IsSuperAdmin: true, TenantID: tenantID, Actor: "public-acme-proxy"}
		dp, err := repo.GetDNSProvider(super, dnsProviderID)
		if err != nil || dp.TenantID != tenantID { // The super admin scope does not check the tenant itself
			return "", fmt.Errorf("DNS-01 provider %q not found in the tenant", dnsProviderID)
		}
		effectiveAccountID := acmeAccountID
		if effectiveAccountID == "" {
			effectiveAccountID = dp.ACMEAccountID
		}
		var acc *store.ACMEAccount
		if effectiveAccountID != "" {
			if acc, err = repo.GetACMEAccount(super, effectiveAccountID); err != nil || acc.TenantID != tenantID {
				return "", errors.New("the ACME account selected for the proxy no longer exists")
			}
		} else if accs := repo.ListACMEAccounts(super); len(accs) == 1 {
			acc = accs[0]
		} else {
			return "", errors.New("no unique ACME account is selected for the public ACME proxy of this DNS provider")
		}
		name := csr.Subject.CommonName
		if name == "" && len(csr.DNSNames) > 0 {
			name = csr.DNSNames[0]
		}
		cert, err := pubACME.RequestPublicCertForCSR(pCtx, super, tenantID, "acme-proxy-"+name, csr, acc, dp)
		if err != nil {
			return "", err
		}
		return cert.CertPEM + cert.ChainPEM, nil
	})
	intACME.SetOnRevokeFunc(func(rCtx context.Context, caID string) {
		if bundle, gErr := revSvc.RefreshCRL(caID); gErr == nil {
			_ = pubDisp.PublishAll(rCtx, store.AccessScope{IsSuperAdmin: true, Actor: "internal-acme"}, caID, bundle)
		}
	})

	deployEngine := deploy.NewEngine(repo, vault, auditLog)
	for _, c := range connectors.Builtin() {
		deployEngine.Register(c)
	}
	deployEngine.Fallback = connectors.ModuleLookup
	api.SetupOfficialModules(repo, auditLog)
	api.LoadActiveModules(repo)

	alerts := monitor.NewAlertDispatcher(repo)
	sched := scheduler.NewService(repo, pkiEngine, revSvc, pubDisp, deployEngine, alerts, auditLog, 15*time.Minute)
	sched.SetPublicACME(pubACME)
	// AUTOCERT_AGENT_RELEASE_PUBKEY_HEX is for own builds signed with another key; agents check their own pinned key anyway.
	releaseKey := updater.OfficialAgentKeyHex
	if k := os.Getenv("AUTOCERT_AGENT_RELEASE_PUBKEY_HEX"); k != "" {
		releaseKey = k
	}
	agentReleases := agentrelease.New(cfg.DataDir, version.Version, releaseKey)
	sched.SetAgentReleases(agentReleases)

	platform := &api.Platform{
		Cfg:           cfg,
		Vault:         vault,
		Repo:          repo,
		Audit:         auditLog,
		AppLog:        appLog,
		Auth:          authMgr,
		Bruteforce:    bruteforce,
		PKI:           pkiEngine,
		Revocation:    revSvc,
		Publishers:    pubDisp,
		ACMEServer:    intACME,
		CEPCES:        cepCES,
		ACMEClient:    pubACME,
		Deploy:        deployEngine,
		Alerts:        alerts,
		Scheduler:     sched,
		AgentReleases: agentReleases,
	}
	platform.SetBaseContext(ctx)

	reloader, err := newTLSCertReloader(cfg.TLSCertFile, cfg.TLSKeyFile, cfg.BaseDomain)
	if err != nil {
		log.Fatalf("server TLS certificate error: %v", err)
	}

	// Leave CurvePreferences nil so Go 1.26 negotiates hybrid PQ key exchange (X25519MLKEM768) by default.
	hardenedTLS := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: reloader.GetCertificate,
	}

	// EST re-enrollment may authenticate with the device certificate (RFC 7030 §3.3.2). Request it without verifying here:
	// ACME clients send none, and the EST handler checks it against the profile's sub-CA.
	enrollTLS := hardenedTLS.Clone()
	enrollTLS.ClientAuth = tls.RequestClientCert

	adminSrv := &http.Server{
		Addr:              cfg.AdminListenAddr,
		Handler:           bodyLimit(platform.BuildAdminHandler(), maxRequestBody, api.AgentReleaseImportPath, api.MaxReleaseImport),
		TLSConfig:         hardenedTLS.Clone(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      3 * time.Minute,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	enrollSrv := &http.Server{
		Addr:              cfg.EnrollListenAddr,
		Handler:           http.MaxBytesHandler(platform.BuildEnrollmentHandler(), maxRequestBody),
		TLSConfig:         enrollTLS,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      3 * time.Minute,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	crlSrv := &http.Server{
		Addr:              cfg.CRLListenAddr,
		Handler:           http.MaxBytesHandler(platform.BuildPublicPKIHandler(), 64<<10),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	winCASrv := &http.Server{
		Addr:              cfg.WinCAListenAddr,
		Handler:           http.MaxBytesHandler(platform.BuildWinCAHandler(), maxRequestBody),
		TLSConfig:         hardenedTLS.Clone(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      3 * time.Minute,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	// Agent listener: enforces a client certificate in the TLS 1.3 handshake. Chain, revocation and the binding to the
	// agentID are checked by the withAgentMTLS middleware (the tenant CAs can change at runtime).
	agentTLS := hardenedTLS.Clone()
	agentTLS.MinVersion = tls.VersionTLS13
	agentTLS.ClientAuth = tls.RequireAnyClientCert
	agentSrv := &http.Server{
		Addr:              cfg.AgentListenAddr,
		Handler:           http.MaxBytesHandler(platform.BuildAgentHandler(), maxRequestBody),
		TLSConfig:         agentTLS,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}

	var bgWG sync.WaitGroup
	bgWG.Add(1)
	go runEncryptedBackupLoop(ctx, cfg, vault, repo, auditLog, &bgWG)
	sched.Start(ctx)

	go func() {
		log.Printf("[Admin web UI & CLI %s] HTTPS active on %s", version.Version, cfg.AdminListenAddr)
		if sErr := adminSrv.ListenAndServeTLS("", ""); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			log.Fatalf("admin listener error: %v", sErr)
		}
	}()
	go func() {
		log.Printf("[Internal ACME & public proxy %s] HTTPS active on %s", version.Version, cfg.EnrollListenAddr)
		if sErr := enrollSrv.ListenAndServeTLS("", ""); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			log.Fatalf("enrollment listener error: %v", sErr)
		}
	}()
	go func() {
		log.Printf("[RFC 5280 CRL & OCSP read-only %s] HTTP active on %s", version.Version, cfg.CRLListenAddr)
		if sErr := crlSrv.ListenAndServe(); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			log.Fatalf("CRL listener error: %v", sErr)
		}
	}()
	go func() {
		log.Printf("[Windows CA / AD auto-enrollment %s] HTTPS active on %s (module active=%v)", version.Version, cfg.WinCAListenAddr, repo.IsWinCAEnabled())
		if sErr := winCASrv.ListenAndServeTLS("", ""); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			log.Fatalf("Windows CA listener error: %v", sErr)
		}
	}()
	go func() {
		log.Printf("[Agent & site relay mTLS %s] HTTPS active on %s", version.Version, cfg.AgentListenAddr)
		if sErr := agentSrv.ListenAndServeTLS("", ""); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			log.Fatalf("agent listener error: %v", sErr)
		}
	}()

	<-ctx.Done()
	log.Println("AutoCert Server shutting down...")
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var shutWG sync.WaitGroup
	for _, srv := range []*http.Server{adminSrv, enrollSrv, crlSrv, winCASrv, agentSrv} {
		shutWG.Add(1)
		go func(s *http.Server) {
			defer shutWG.Done()
			_ = s.Shutdown(shutCtx)
		}(srv)
	}
	shutWG.Wait()
	bgWG.Wait()
}

// bodyLimit is http.MaxBytesHandler with a larger limit for one upload path (the offline agent release import,
// superadmin only; the handler checks the session before it reads the body).
func bodyLimit(h http.Handler, n int64, largePath string, largeN int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := n
		if r.Method == http.MethodPost && r.URL.Path == largePath {
			limit = largeN
		}
		r2 := *r
		r2.Body = http.MaxBytesReader(w, r.Body, limit)
		h.ServeHTTP(w, &r2)
	})
}
