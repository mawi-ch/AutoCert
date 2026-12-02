package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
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
		Handler:           platform.BuildAdminHandler(),
		TLSConfig:         hardenedTLS,
		ReadHeaderTimeout: 10 * time.Second,
	}
	enrollSrv := &http.Server{
		Addr:              cfg.EnrollListenAddr,
		Handler:           platform.BuildEnrollmentHandler(),
		TLSConfig:         hardenedTLS,
		ReadHeaderTimeout: 10 * time.Second,
	}
	crlSrv := &http.Server{
		Addr:              cfg.CRLListenAddr,
		Handler:           platform.BuildPublicPKIHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	winCASrv := &http.Server{
		Addr:              cfg.WinCAListenAddr,
		Handler:           platform.BuildWinCAHandler(),
		TLSConfig:         hardenedTLS,
		ReadHeaderTimeout: 10 * time.Second,
	}
	// Agent-Listener: erzwingt ein Client-Zertifikat im TLS-Handshake. Kette, Widerruf und die Bindung an die
	// agentID prüft die Middleware withAgentMTLS (die Mandanten-CAs sind zur Laufzeit veränderlich).
	agentTLS := hardenedTLS.Clone()
	agentTLS.MinVersion = tls.VersionTLS12
	agentTLS.ClientAuth = tls.RequireAnyClientCert
	agentSrv := &http.Server{
		Addr:              cfg.AgentListenAddr,
		Handler:           platform.BuildAgentHandler(),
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

func bootstrapInitialAdminAndTenant(cfg *config.ServerConfig, repo *store.Repository, auditLog *audit.Logger) error {
	super := store.AccessScope{IsSuperAdmin: true, Actor: "bootstrap"}
	if len(repo.ListTenants(super)) == 0 {
		if _, err := repo.CreateTenant(super, "default", "Standard-Mandant", cfg.BootstrapAdminEmail); err != nil {
			return err
		}
	}
	if _, err := repo.FindUserByUsername(cfg.BootstrapAdminUser); err != nil {
		pw := cfg.BootstrapAdminPassword
		generated := false
		if pw == "" {
			raw := make([]byte, 12)
			_, _ = rand.Read(raw)
			pw = "AC#" + hex.EncodeToString(raw)
			generated = true
		}
		hash, err := acrypto.HashPassword(pw)
		if err != nil {
			return err
		}
		u := &store.User{
			Username:     cfg.BootstrapAdminUser,
			Email:        cfg.BootstrapAdminEmail,
			AuthSource:   "local",
			PasswordHash: hash,
			GlobalRole:   "GlobalSuperAdmin",
		}
		if err := repo.SaveUser(super, u); err != nil {
			return err
		}
		auditLog.Record("", "bootstrap", "127.0.0.1", "user.bootstrap_created", "user", u.ID, map[string]string{"username": u.Username})
		repo.SyncAudit()
		if generated {
			log.Printf("========================================================================")
			log.Printf("INITIALER SUPER-ADMIN ERSTELLT: Benutzer=%q | Einmal-Passwort=%q", u.Username, pw)
			log.Printf("Bitte sofort nach dem ersten Login ändern und TOTP-MFA aktivieren!")
			log.Printf("========================================================================")
		}
	}
	return nil
}

func ensureServerTLSCert(certPath, keyPath, baseDomain string) error {
	if _, err := os.Stat(certPath); err == nil {
		if _, kErr := os.Stat(keyPath); kErr == nil {
			return nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: baseDomain, Organization: []string{"AutoCert Bootstrap TLS"}},
		DNSNames:     []string{baseDomain, "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	return os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
}

func runEncryptedBackupLoop(ctx context.Context, cfg *config.ServerConfig, vault *acrypto.EnvelopeVault, repo *store.Repository, auditLog *audit.Logger) {
	if cfg.BackupDir == "" || cfg.BackupScheduleHours <= 0 {
		return
	}
	_ = os.MkdirAll(cfg.BackupDir, 0o700)
	ticker := time.NewTicker(time.Duration(cfg.BackupScheduleHours) * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			raw, err := repo.ExportSnapshot()
			if err != nil {
				continue
			}
			bDEK, err := vault.GenerateTenantDEK("system-backup")
			if err != nil {
				continue
			}
			sealed, err := vault.SealTenantSecret("system-backup", bDEK, "snapshot", time.Now().UTC().Format("20060102"), raw)
			if err != nil {
				continue
			}
			fname := filepath.Join(cfg.BackupDir, fmt.Sprintf("autocert_backup_%s.enc", time.Now().UTC().Format("20060102_150405")))
			content := fmt.Sprintf(`{"dek":%q,"ciphertext":%q,"nonce":%q}`, bDEK.Ciphertext, sealed.Ciphertext, sealed.Nonce)
			if wErr := os.WriteFile(fname, []byte(content), 0o600); wErr == nil {
				auditLog.Record("", "system-backup", "127.0.0.1", "backup.created", "backup", fname, nil)
				repo.SyncAudit()
			}
		}
	}
}
