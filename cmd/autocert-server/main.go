package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/mawi-ch/AutoCert/internal/acmeclient"
	"github.com/mawi-ch/AutoCert/internal/acmeserver"
	"github.com/mawi-ch/AutoCert/internal/api"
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
	"github.com/mawi-ch/AutoCert/internal/version"
)

// maxRequestBody begrenzt Anfragekörper aller Listener (Schutz vor Speichererschöpfung); Zertifikats-/PFX-Importe sind deutlich kleiner.
const maxRequestBody = 8 << 20

func main() {
	if len(os.Args) >= 3 && os.Args[1] == "--service" {
		if err := handleServiceCommand(os.Args[2]); err != nil {
			log.Fatalf("Service-Befehl fehlgeschlagen: %v", err)
		}
		return
	}
	if isWindowsService() {
		if err := runAsWindowsService(runServer); err != nil {
			log.Fatalf("Windows-Dienst Fehler: %v", err)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	runServer(ctx)
}

func runServer(ctx context.Context) {
	log.Printf("Starte AutoCert Server %s ...", version.Version)

	cfg, err := config.LoadServerConfig()
	if err != nil {
		log.Fatalf("Konfigurationsfehler: %v", err)
	}

	masterKEK, err := config.LoadOrInitMasterKey(cfg.MasterKeyFile, true)
	if err != nil {
		log.Fatalf("Vault Master-Key Fehler: %v", err)
	}
	vault, err := acrypto.NewConfigurableEnvelopeVault(masterKEK, cfg.DBEncryptionEnabled)
	if err != nil {
		log.Fatalf("EnvelopeVault Fehler: %v", err)
	}

	repo, err := store.NewRepository(vault, cfg.DataDir)
	if err != nil {
		log.Fatalf("Repository Fehler: %v", err)
	}

	auditLog := audit.NewLogger(cfg.SyslogAddr, cfg.SyslogFormat)
	auditLog.SetMACKey(deriveAuditMACKey(masterKEK))

	// Produktive PostgreSQL-17-Anbindung aktivieren (falls AUTOCERT_DATABASE_URL gesetzt ist),
	// sonst eingebettetes Pure-Go SQLite (WAL) für nativen Einzelserver-Betrieb auf Windows & Linux.
	if cfg.DatabaseURL != "" {
		pgCtx, pgCancel := context.WithTimeout(context.Background(), 20*time.Second)
		pgBackend, err := store.NewPostgresBackend(pgCtx, cfg.DatabaseURL)
		pgCancel()
		if err != nil {
			log.Fatalf("PostgreSQL-17 Verbindungsfehler: %v", err)
		}
		defer pgBackend.Close()

		attachCtx, attachCancel := context.WithTimeout(context.Background(), 15*time.Second)
		if err := repo.AttachPostgres(attachCtx, pgBackend, auditLog); err != nil {
			attachCancel()
			log.Fatalf("PostgreSQL-Zustandsinitialisierung fehlgeschlagen: %v", err)
		}
		attachCancel()
		log.Printf("[PostgreSQL 17] Verbunden (DB-Feldverschlüsselung aktiv=%v)", vault.IsEncryptionEnabled())
	} else {
		sqlitePath := os.Getenv("AUTOCERT_SQLITE_PATH")
		if sqlitePath == "" {
			sqlitePath = filepath.Join(cfg.DataDir, "autocert.db")
		}
		sqCtx, sqCancel := context.WithTimeout(context.Background(), 15*time.Second)
		sqBackend, err := store.NewSQLiteBackend(sqCtx, sqlitePath)
		sqCancel()
		if err != nil {
			log.Fatalf("SQLite Verbindungsfehler (%s): %v", sqlitePath, err)
		}
		defer sqBackend.Close()

		attachCtx, attachCancel := context.WithTimeout(context.Background(), 15*time.Second)
		if err := repo.AttachSQLite(attachCtx, sqBackend, auditLog); err != nil {
			attachCancel()
			log.Fatalf("SQLite-Zustandsinitialisierung fehlgeschlagen: %v", err)
		}
		attachCancel()
		log.Printf("[SQLite WAL] Verbunden auf %s (DB-Feldverschlüsselung aktiv=%v)", sqlitePath, vault.IsEncryptionEnabled())
	}

	if err := bootstrapInitialAdminAndTenant(cfg, repo, auditLog); err != nil {
		log.Fatalf("Bootstrap Fehler: %v", err)
	}

	if err := ensureServerTLSCert(cfg.TLSCertFile, cfg.TLSKeyFile, cfg.BaseDomain); err != nil {
		log.Fatalf("TLS-Bootstrap Fehler: %v", err)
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
	intACME := acmeserver.NewServer(enrollBase, repo, vault, pkiEngine, auditLog)
	cepCES := acmeserver.NewCEPCESHandler(winCABase, repo, pkiEngine, authMgr, auditLog)
	pubACME := acmeclient.NewManager(repo, vault)
	intACME.SetPublicProxyFunc(func(pCtx context.Context, tenantID, dnsProviderID string, csr *x509.CertificateRequest) (string, error) {
		super := store.AccessScope{IsSuperAdmin: true, TenantID: tenantID, Actor: "public-acme-proxy"}
		dp, err := repo.GetDNSProvider(super, dnsProviderID)
		if err != nil {
			return "", fmt.Errorf("DNS-01 Provider %q nicht gefunden: %w", dnsProviderID, err)
		}
		accs := repo.ListACMEAccounts(super)
		if len(accs) == 0 {
			return "", errors.New("kein öffentlicher ACME-Account im Mandanten konfiguriert")
		}
		cn := csr.Subject.CommonName
		if cn == "" && len(csr.DNSNames) > 0 {
			cn = csr.DNSNames[0]
		}
		cert, err := pubACME.RequestOrRenewPublicCert(pCtx, super, tenantID, "acme-proxy-"+cn, cn, csr.DNSNames, "ECDSA-P256", accs[0], dp)
		if err != nil {
			return "", err
		}
		return cert.CertPEM + cert.ChainPEM, nil
	})

	deployEngine := deploy.NewEngine(repo, vault, auditLog)
	deployEngine.Register(&connectors.FortiGateConnector{})
	deployEngine.Register(&connectors.FortiMailConnector{})
	deployEngine.Register(&connectors.FortiPAMConnector{})
	deployEngine.Register(&connectors.NetScalerConnector{})
	deployEngine.Register(&connectors.SSHWebserverConnector{ServerKind: "ssh_nginx"})
	deployEngine.Register(&connectors.SSHWebserverConnector{ServerKind: "ssh_apache"})
	deployEngine.Register(&connectors.WinRMJEAConnector{})
	deployEngine.Register(&connectors.CloudWebhookConnector{})
	deployEngine.Register(&connectors.ProxmoxConnector{Kind: "proxmox_ve"})
	deployEngine.Register(&connectors.ProxmoxConnector{Kind: "proxmox_pbs"})
	deployEngine.Register(&connectors.VMwareConnector{Kind: "vmware_vcenter"})
	deployEngine.Register(&connectors.VMwareConnector{Kind: "vmware_esxi"})
	deployEngine.Register(&connectors.PaloAltoConnector{})
	deployEngine.Register(&connectors.HAProxyConnector{})
	deployEngine.Register(&connectors.KempConnector{})
	deployEngine.Register(&connectors.SophosConnector{})
	deployEngine.Register(&connectors.SynologyConnector{})
	deployEngine.Register(&connectors.F5Connector{})

	alerts := monitor.NewAlertDispatcher(repo)
	sched := scheduler.NewService(repo, pkiEngine, revSvc, pubDisp, deployEngine, alerts, auditLog, 15*time.Minute)

	platform := &api.Platform{
		Cfg:        cfg,
		Vault:      vault,
		Repo:       repo,
		Audit:      auditLog,
		Auth:       authMgr,
		Bruteforce: auth.NewBruteforceGuard(cfg.BruteforceMaxAttempts, cfg.BruteforceLockoutMinutes),
		PKI:        pkiEngine,
		Revocation: revSvc,
		Publishers: pubDisp,
		ACMEServer: intACME,
		CEPCES:     cepCES,
		ACMEClient: pubACME,
		Deploy:     deployEngine,
		Alerts:     alerts,
		Scheduler:  sched,
	}

	hardenedTLS := &tls.Config{
		MinVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
		},
	}

	adminSrv := &http.Server{
		Addr:              cfg.AdminListenAddr,
		Handler:           http.MaxBytesHandler(platform.BuildAdminHandler(), maxRequestBody),
		TLSConfig:         hardenedTLS,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second, // Slowloris-Schutz; kein WriteTimeout, da Ausstellung/Export länger dauern können
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	enrollSrv := &http.Server{
		Addr:              cfg.EnrollListenAddr,
		Handler:           http.MaxBytesHandler(platform.BuildEnrollmentHandler(), maxRequestBody),
		TLSConfig:         hardenedTLS,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second, // Slowloris-Schutz; kein WriteTimeout, da Ausstellung/Export länger dauern können
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	crlSrv := &http.Server{
		Addr:              cfg.CRLListenAddr,
		Handler:           http.MaxBytesHandler(platform.BuildPublicPKIHandler(), 64<<10),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second, // Slowloris-Schutz; kein WriteTimeout, da Ausstellung/Export länger dauern können
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	winCASrv := &http.Server{
		Addr:              cfg.WinCAListenAddr,
		Handler:           http.MaxBytesHandler(platform.BuildWinCAHandler(), maxRequestBody),
		TLSConfig:         hardenedTLS,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second, // Slowloris-Schutz; kein WriteTimeout, da Ausstellung/Export länger dauern können
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	// Agent-Listener: erzwingt ein Client-Zertifikat im TLS-Handshake. Kette, Widerruf und die Bindung an die
	// agentID prüft die Middleware withAgentMTLS (die Mandanten-CAs sind zur Laufzeit veränderlich).
	agentTLS := hardenedTLS.Clone()
	agentTLS.MinVersion = tls.VersionTLS12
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

	go runEncryptedBackupLoop(ctx, cfg, vault, repo, auditLog)
	sched.Start(ctx)

	go func() {
		log.Printf("[Admin Web-UI & CLI %s] HTTPS aktiv auf %s", version.Version, cfg.AdminListenAddr)
		if sErr := adminSrv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			log.Fatalf("Admin-Listener Fehler: %v", sErr)
		}
	}()
	go func() {
		log.Printf("[Interner ACME & Site-Relay %s] HTTPS aktiv auf %s", version.Version, cfg.EnrollListenAddr)
		if sErr := enrollSrv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			log.Fatalf("Enrollment-Listener Fehler: %v", sErr)
		}
	}()
	go func() {
		log.Printf("[RFC-5280 CRL & OCSP Read-Only %s] HTTP aktiv auf %s", version.Version, cfg.CRLListenAddr)
		if sErr := crlSrv.ListenAndServe(); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			log.Fatalf("CRL-Listener Fehler: %v", sErr)
		}
	}()
	go func() {
		log.Printf("[Windows CA / AD Auto-Enrollment %s] HTTPS aktiv auf %s (Modul aktiv=%v)", version.Version, cfg.WinCAListenAddr, repo.IsWinCAEnabled())
		if sErr := winCASrv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			log.Fatalf("Windows-CA-Listener Fehler: %v", sErr)
		}
	}()
	go func() {
		log.Printf("[Agent & Site-Relay mTLS %s] HTTPS aktiv auf %s", version.Version, cfg.AgentListenAddr)
		if sErr := agentSrv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			log.Fatalf("Agent-Listener Fehler: %v", sErr)
		}
	}()

	<-ctx.Done()
	log.Println("AutoCert Server fährt kontrolliert herunter...")
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = adminSrv.Shutdown(shutCtx)
	_ = enrollSrv.Shutdown(shutCtx)
	_ = crlSrv.Shutdown(shutCtx)
	_ = winCASrv.Shutdown(shutCtx)
	_ = agentSrv.Shutdown(shutCtx)
}
