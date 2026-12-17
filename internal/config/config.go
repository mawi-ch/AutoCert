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

// ServerConfig contains the entire typed and validated server configuration.
type ServerConfig struct {
	Env              string
	BaseDomain       string
	PublicCRLBaseURL string

	// Strict 5-port listener separation
	AdminListenAddr  string // default :8443 (HTTPS: Web UI & Admin/CLI API)
	EnrollListenAddr string // default :8444 (HTTPS: internal & public-proxy ACME server)
	CRLListenAddr    string // default :8080 (plain HTTP read-only: CRL & OCSP per RFC 5280)
	WinCAListenAddr  string // default :8445 (HTTPS: modular Windows CA / CEP-CES & GPO)
	AgentListenAddr  string // default :8446 (HTTPS/mTLS: AutoCert Agent & site-relay polling)
	WinCAEnabled     bool   // Global module toggle (AUTOCERT_WINCA_ENABLED, default false)

	TLSCertFile string
	TLSKeyFile  string

	// Access control & brute-force protection
	AdminIPAllowlist         []*net.IPNet
	RateLimitRPS             int
	BruteforceMaxAttempts    int
	BruteforceLockoutMinutes int

	// Database & persistence
	DBEncryptionEnabled bool
	DataDir             string

	// Envelope encryption master KEK
	MasterKeyFile string

	// Bootstrap Super-Admin
	BootstrapAdminUser     string
	BootstrapAdminEmail    string
	BootstrapAdminPassword string
	RequireAdminMFA        bool // Administrators must set up TOTP MFA before they may use the API

	// Global auth providers (additionally configurable per tenant in the DB)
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

	// Encrypted auto backups & syslog/CEF
	BackupDir           string
	BackupScheduleHours int
	BackupRetentionDays int
	SyslogAddr          string
	SyslogFormat        string
}

// LoadServerConfig loads and validates the server configuration from environment variables (including an optional .env file).
func LoadServerConfig() (*ServerConfig, error) {
	LoadDotEnv()
	dataDir := getEnv("AUTOCERT_DATA_DIR", "./data")
	cfg := &ServerConfig{
		Env:                      getEnv("AUTOCERT_ENV", "production"),
		BaseDomain:               getEnv("AUTOCERT_BASE_DOMAIN", "localhost"),
		PublicCRLBaseURL:         strings.TrimRight(getEnv("AUTOCERT_PUBLIC_CRL_BASE_URL", "http://localhost:8080"), "/"),
		AdminListenAddr:          getEnv("AUTOCERT_ADMIN_LISTEN_ADDR", ":8443"),
		EnrollListenAddr:         getEnv("AUTOCERT_ENROLL_LISTEN_ADDR", ":8444"),
		CRLListenAddr:            getEnv("AUTOCERT_CRL_LISTEN_ADDR", ":8080"),
		WinCAListenAddr:          getEnv("AUTOCERT_WINCA_LISTEN_ADDR", ":8445"),
		AgentListenAddr:          getEnv("AUTOCERT_AGENT_LISTEN_ADDR", ":8446"),
		WinCAEnabled:             getEnvBool("AUTOCERT_WINCA_ENABLED", false),
		TLSCertFile:              getEnv("AUTOCERT_TLS_CERT_FILE", filepath.Join(dataDir, "tls", "server.crt")),
		TLSKeyFile:               getEnv("AUTOCERT_TLS_KEY_FILE", filepath.Join(dataDir, "tls", "server.key")),
		RateLimitRPS:             getEnvInt("AUTOCERT_RATE_LIMIT_RPS", 15),
		BruteforceMaxAttempts:    getEnvInt("AUTOCERT_BRUTEFORCE_MAX_ATTEMPTS", 5),
		BruteforceLockoutMinutes: getEnvInt("AUTOCERT_BRUTEFORCE_LOCKOUT_MINUTES", 15),
		DBEncryptionEnabled:      getEnvBool("AUTOCERT_DB_ENCRYPTION_ENABLED", true),
		DataDir:                  dataDir,
		MasterKeyFile:            getEnv("AUTOCERT_MASTER_KEY_FILE", "./secrets/autocert_master_key"),
		BootstrapAdminUser:       getEnv("AUTOCERT_BOOTSTRAP_ADMIN_USER", "admin"),
		BootstrapAdminEmail:      getEnv("AUTOCERT_BOOTSTRAP_ADMIN_EMAIL", "admin@localhost"),
		BootstrapAdminPassword:   os.Getenv("AUTOCERT_BOOTSTRAP_ADMIN_PASSWORD"),
		RequireAdminMFA:          getEnvBool("AUTOCERT_REQUIRE_ADMIN_MFA", false),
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

	addrs := map[string]string{
		"admin":  cfg.AdminListenAddr,
		"acme":   cfg.EnrollListenAddr,
		"crl":    cfg.CRLListenAddr,
		"win_ca": cfg.WinCAListenAddr,
		"agent":  cfg.AgentListenAddr,
	}
	seenAddrs := make(map[string]bool)
	for _, a := range addrs {
		if seenAddrs[a] {
			return nil, errors.New("security violation: admin, ACME, CRL, Windows CA and agent listeners must run on separate ports")
		}
		seenAddrs[a] = true
	}

	rawAllowlist := getEnv("AUTOCERT_ADMIN_IP_ALLOWLIST", DefaultRFC1918AllowlistCSV)
	parsed, err := ParseCIDRList(rawAllowlist)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR entry in AUTOCERT_ADMIN_IP_ALLOWLIST: %w", err)
	}
	cfg.AdminIPAllowlist = parsed

	return cfg, nil
}

const DefaultRFC1918AllowlistCSV = "127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"

// ParseCIDRList parses a comma-separated list of IPv4/IPv6 CIDRs or single IPs.
func ParseCIDRList(rawCSV string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, entry := range strings.FieldsFunc(rawCSV, func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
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
			return nil, fmt.Errorf("%q: %w", entry, err)
		}
		out = append(out, cidr)
	}
	return out, nil
}

// LoadOrInitMasterKey loads the 32-byte master KEK for auto-unseal or creates it securely in dev/first-start mode.
func LoadOrInitMasterKey(path string, allowAutoCreate bool) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) && allowAutoCreate {
			if mkErr := os.MkdirAll(filepath.Dir(path), 0o700); mkErr != nil {
				return nil, fmt.Errorf("directory for the master key could not be created: %w", mkErr)
			}
			raw := make([]byte, 32)
			if _, rErr := rand.Read(raw); rErr != nil {
				return nil, rErr
			}
			hexKey := hex.EncodeToString(raw)
			if wErr := os.WriteFile(path, []byte(hexKey+"\n"), 0o600); wErr != nil {
				return nil, fmt.Errorf("master key could not be written: %w", wErr)
			}
			return raw, nil
		}
		return nil, fmt.Errorf("master key file %q not readable: %w", path, err)
	}

	trimmed := strings.TrimSpace(string(data))
	decoded, err := hex.DecodeString(trimmed)
	if err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if len(trimmed) == 32 {
		return []byte(trimmed), nil
	}
	return nil, errors.New("master key must be exactly 32 bytes (raw or 64 hex characters)")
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
