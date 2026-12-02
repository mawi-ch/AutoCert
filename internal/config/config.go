package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ServerConfig enthält die gesamte typisierte und validierte Server-Konfiguration.
type ServerConfig struct {
	Env              string
	BaseDomain       string
	PublicCRLBaseURL string

	// Strikte 4-Port-Listener-Trennung (4. Port :8445 für modulares Windows CA / AD Auto-Enrollment)
	AdminListenAddr  string // Standard :8443 (HTTPS: Web-UI & Admin/CLI API)
	EnrollListenAddr string // Standard :8444 (HTTPS/mTLS: Interner ACME & Agent/Site-Relay)
	CRLListenAddr    string // Standard :8080 (Plain HTTP Read-Only: CRL & OCSP gemäss RFC 5280)
	WinCAListenAddr  string // Standard :8445 (HTTPS: Modulares Windows CA / CEP-CES & GPO)
	WinCAEnabled     bool   // Globaler Modul-Schalter (AUTOCERT_WINCA_ENABLED, Default false)

	TLSCertFile string
	TLSKeyFile  string

	// Zugriffsschutz & Bruteforce-Abwehr
	AdminIPAllowlist         []*net.IPNet
	RateLimitRPS             int
	BruteforceMaxAttempts    int
	BruteforceLockoutMinutes int

	// Datenbank & Persistenz
	DatabaseURL         string
	DBEncryptionEnabled bool
	DataDir             string

	// Envelope Encryption Master-KEK
	MasterKeyFile string

	// Bootstrap Super-Admin
	BootstrapAdminUser     string
	BootstrapAdminEmail    string
	BootstrapAdminPassword string

	// Globale Auth-Provider (pro Mandant zusätzlich in DB konfigurierbar)
	EntraEnabled      bool
	EntraTenantID     string
	EntraClientID     string
	EntraClientSecret string
	EntraRedirectURL  string

	LDAPEnabled      bool
	LDAPURL          string
	LDAPBindDN       string
	LDAPBindPassword string
	LDAPBaseDN       string

	// Verschlüsselte Auto-Backups & Syslog/CEF
	BackupDir           string
	BackupScheduleHours int
	BackupRetentionDays int
	SyslogAddr          string
	SyslogFormat        string
}

// LoadServerConfig lädt und validiert die Server-Konfiguration aus Umgebungsvariablen (inkl. optionaler .env-Datei).
func LoadServerConfig() (*ServerConfig, error) {
	LoadDotEnv()
	cfg := &ServerConfig{
		Env:                      getEnv("AUTOCERT_ENV", "production"),
		BaseDomain:               getEnv("AUTOCERT_BASE_DOMAIN", "localhost"),
		PublicCRLBaseURL:         strings.TrimRight(getEnv("AUTOCERT_PUBLIC_CRL_BASE_URL", "http://localhost:8080"), "/"),
		AdminListenAddr:          getEnv("AUTOCERT_ADMIN_LISTEN_ADDR", ":8443"),
		EnrollListenAddr:         getEnv("AUTOCERT_ENROLL_LISTEN_ADDR", ":8444"),
		CRLListenAddr:            getEnv("AUTOCERT_CRL_LISTEN_ADDR", ":8080"),
		WinCAListenAddr:          getEnv("AUTOCERT_WINCA_LISTEN_ADDR", ":8445"),
		WinCAEnabled:             getEnvBool("AUTOCERT_WINCA_ENABLED", false),
		TLSCertFile:              getEnv("AUTOCERT_TLS_CERT_FILE", "./data/tls/server.crt"),
		TLSKeyFile:               getEnv("AUTOCERT_TLS_KEY_FILE", "./data/tls/server.key"),
		RateLimitRPS:             getEnvInt("AUTOCERT_RATE_LIMIT_RPS", 15),
		BruteforceMaxAttempts:    getEnvInt("AUTOCERT_BRUTEFORCE_MAX_ATTEMPTS", 5),
		BruteforceLockoutMinutes: getEnvInt("AUTOCERT_BRUTEFORCE_LOCKOUT_MINUTES", 15),
		DatabaseURL:              os.Getenv("AUTOCERT_DATABASE_URL"),
		DBEncryptionEnabled:      getEnvBool("AUTOCERT_DB_ENCRYPTION_ENABLED", true),
		DataDir:                  getEnv("AUTOCERT_DATA_DIR", "./data"),
		MasterKeyFile:            getEnv("AUTOCERT_MASTER_KEY_FILE", "./secrets/autocert_master_key"),
		BootstrapAdminUser:       getEnv("AUTOCERT_BOOTSTRAP_ADMIN_USER", "admin"),
		BootstrapAdminEmail:      getEnv("AUTOCERT_BOOTSTRAP_ADMIN_EMAIL", "admin@localhost"),
		BootstrapAdminPassword:   os.Getenv("AUTOCERT_BOOTSTRAP_ADMIN_PASSWORD"),
		EntraEnabled:             getEnvBool("AUTOCERT_ENTRA_ENABLED", false),
		EntraTenantID:            os.Getenv("AUTOCERT_ENTRA_TENANT_ID"),
		EntraClientID:            os.Getenv("AUTOCERT_ENTRA_CLIENT_ID"),
		EntraClientSecret:        os.Getenv("AUTOCERT_ENTRA_CLIENT_SECRET"),
		EntraRedirectURL:         os.Getenv("AUTOCERT_ENTRA_REDIRECT_URL"),
		LDAPEnabled:              getEnvBool("AUTOCERT_LDAP_ENABLED", false),
		LDAPURL:                  os.Getenv("AUTOCERT_LDAP_URL"),
		LDAPBindDN:               os.Getenv("AUTOCERT_LDAP_BIND_DN"),
		LDAPBindPassword:         os.Getenv("AUTOCERT_LDAP_BIND_PASSWORD"),
		LDAPBaseDN:               os.Getenv("AUTOCERT_LDAP_BASE_DN"),
		BackupDir:                getEnv("AUTOCERT_BACKUP_DIR", "./backups"),
		BackupScheduleHours:      getEnvInt("AUTOCERT_BACKUP_SCHEDULE_HOURS", 24),
		BackupRetentionDays:      getEnvInt("AUTOCERT_BACKUP_RETENTION_DAYS", 30),
		SyslogAddr:               os.Getenv("AUTOCERT_SYSLOG_ADDR"),
		SyslogFormat:             getEnv("AUTOCERT_SYSLOG_FORMAT", "cef"),
	}

	if cfg.AdminListenAddr == cfg.EnrollListenAddr || cfg.AdminListenAddr == cfg.CRLListenAddr || cfg.EnrollListenAddr == cfg.CRLListenAddr ||
		cfg.WinCAListenAddr == cfg.AdminListenAddr || cfg.WinCAListenAddr == cfg.EnrollListenAddr || cfg.WinCAListenAddr == cfg.CRLListenAddr {
		return nil, errors.New("sicherheitsverstoss: Admin-, Enrollment-, CRL- und Windows-CA-Listener müssen auf getrennten Ports laufen")
	}

	rawAllowlist := getEnv("AUTOCERT_ADMIN_IP_ALLOWLIST", "127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16")
	for _, entry := range strings.Split(rawAllowlist, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if !strings.Contains(entry, "/") {
			if strings.Contains(entry, ":") {
				entry += "/128"
			} else {
				entry += "/32"
			}
		}
		_, cidr, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, fmt.Errorf("ungültiger CIDR-Eintrag in AUTOCERT_ADMIN_IP_ALLOWLIST (%q): %w", entry, err)
		}
		cfg.AdminIPAllowlist = append(cfg.AdminIPAllowlist, cidr)
	}

	return cfg, nil
}

// LoadOrInitMasterKey lädt den 32-Byte Master-KEK für Auto-Unseal oder legt ihn im Dev-/Erststartmodus sicher an.
func LoadOrInitMasterKey(path string, allowAutoCreate bool) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) && allowAutoCreate {
			if mkErr := os.MkdirAll(filepath.Dir(path), 0o700); mkErr != nil {
				return nil, fmt.Errorf("verzeichnis für Master-Key konnte nicht angelegt werden: %w", mkErr)
			}
			raw := make([]byte, 32)
			if _, rErr := rand.Read(raw); rErr != nil {
				return nil, rErr
			}
			hexKey := hex.EncodeToString(raw)
			if wErr := os.WriteFile(path, []byte(hexKey+"\n"), 0o600); wErr != nil {
				return nil, fmt.Errorf("master-Key konnte nicht geschrieben werden: %w", wErr)
			}
			return raw, nil
		}
		return nil, fmt.Errorf("master-Key-Datei %q nicht lesbar: %w", path, err)
	}

	trimmed := strings.TrimSpace(string(data))
	decoded, err := hex.DecodeString(trimmed)
	if err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if len(trimmed) == 32 {
		return []byte(trimmed), nil
	}
	return nil, errors.New("master-Key muss exakt 32 Bytes (roh oder 64 Zeichen Hex) lang sein")
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func getEnvBool(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}
