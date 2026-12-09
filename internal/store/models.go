package store

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/crypto"
)

type Tenant struct {
	ID                string             `json:"id"`
	Slug              string             `json:"slug"`
	Name              string             `json:"name"`
	ContactEmail      string             `json:"contact_email"`
	WrappedDEK        *crypto.SealedBlob `json:"wrapped_dek"`
	AgentUpdatePolicy string             `json:"agent_update_policy"`
	IPAllowlist       []string           `json:"ip_allowlist"`
	Active            bool               `json:"active"`
	CreatedAt         time.Time          `json:"created_at"`
}

type User struct {
	ID               string             `json:"id"`
	TenantID         string             `json:"tenant_id,omitempty"` // leer = Global MSP User
	Username         string             `json:"username"`
	Email            string             `json:"email"`
	AuthSource       string             `json:"auth_source"` // local, ad_ldaps, entra_oidc
	PasswordHash     string             `json:"password_hash,omitempty"`
	TOTPSecretSealed *crypto.SealedBlob `json:"totp_secret_sealed,omitempty"`
	TOTPEnabled      bool               `json:"totp_enabled"`
	GlobalRole       string             `json:"global_role,omitempty"`
	TenantRole       string             `json:"tenant_role,omitempty"`
	Disabled         bool               `json:"disabled"`
	// TokenVersion wird bei sicherheitsrelevanten Änderungen (Passwort, Rollen, Mandant, MFA, Sperre)
	// serverseitig erhöht und macht alle zuvor ausgestellten Sitzungs-Tokens sofort ungültig.
	TokenVersion int `json:"token_version"`
	// MustChangePassword erzwingt vor jeder weiteren Aktion einen Passwortwechsel (Bootstrap-/Admin-gesetzte Passwörter).
	MustChangePassword bool `json:"must_change_password,omitempty"`
	// RecoveryCodeHashes: SHA-256 der noch unverbrauchten Einmal-Wiederherstellungscodes (MFA-Verlust).
	RecoveryCodeHashes []string `json:"recovery_code_hashes,omitempty"`
	// TOTPLastStep: zuletzt akzeptierter TOTP-Zeitschritt – verhindert die Wiederverwendung eines Codes.
	TOTPLastStep int64      `json:"totp_last_step,omitempty"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

type CertificateAuthority struct {
	ID                 string             `json:"id"`
	TenantID           string             `json:"tenant_id"`
	ParentCAID         string             `json:"parent_ca_id,omitempty"`
	Slug               string             `json:"slug"`
	CommonName         string             `json:"common_name"`
	CAType             string             `json:"ca_type"`       // root, issuing_subca, external_csr_subca
	KeyAlgorithm       string             `json:"key_algorithm"` // RSA-4096, ECDSA-P256, ECDSA-P384
	Status             string             `json:"status"`        // pending_csr, active, locked_offline, revoked
	CertPEM            string             `json:"cert_pem,omitempty"`
	ChainPEM           string             `json:"chain_pem,omitempty"`
	CSRPEM             string             `json:"csr_pem,omitempty"`
	PrivateKeySealed   *crypto.SealedBlob `json:"private_key_sealed"`
	CRLNumber          int64              `json:"crl_number"`
	CRLValidityHours   int                `json:"crl_validity_hours"`
	CustomCRLURLs      []string           `json:"custom_crl_urls,omitempty"` // ersetzt die Standard-CDP der ausgestellten Zertifikate
	CustomOCSPURLs     []string           `json:"custom_ocsp_urls,omitempty"`
	CustomAIAURLs      []string           `json:"custom_aia_urls,omitempty"`
	NameConstraintsDNS []string           `json:"name_constraints_dns,omitempty"`
	ACMEOpenAccess     *ACMEOpenAccess    `json:"acme_open_access,omitempty"` // nil = ACME nur mit EAB
	NotBefore          time.Time          `json:"not_before"`
	NotAfter           time.Time          `json:"not_after"`
	CreatedAt          time.Time          `json:"created_at"`
}

type DNSProvider struct {
	ID                        string             `json:"id"`
	TenantID                  string             `json:"tenant_id"`
	Name                      string             `json:"name"`
	ProviderCode              string             `json:"provider_code"` // cloudflare, azure, route53, hetzner, rfc2136, infoblox, powerdns, webhook
	ChallengeAliasDomain      string             `json:"challenge_alias_domain,omitempty"`
	CredentialsSealed         *crypto.SealedBlob `json:"credentials_sealed"`
	PropagationTimeoutSeconds int                `json:"propagation_timeout_seconds"`
	ACMEAccountID             string             `json:"acme_account_id,omitempty"`  // öffentliches Konto für den ACME-Proxy
	ACMEOpenAccess            *ACMEOpenAccess    `json:"acme_open_access,omitempty"` // nil = Proxy nur mit EAB
	CreatedAt                 time.Time          `json:"created_at"`
}

type ACMEAccount struct {
	ID               string             `json:"id"`
	TenantID         string             `json:"tenant_id"`
	Name             string             `json:"name"`
	DirectoryURL     string             `json:"directory_url"`
	Email            string             `json:"email"`
	EABKID           string             `json:"eab_kid,omitempty"`
	EABHMACSealed    *crypto.SealedBlob `json:"eab_hmac_sealed,omitempty"`
	AccountKeySealed *crypto.SealedBlob `json:"account_key_sealed"`
	AccountURL       string             `json:"account_url,omitempty"`
	CreatedAt        time.Time          `json:"created_at"`
}

type Certificate struct {
	ID               string             `json:"id"`
	TenantID         string             `json:"tenant_id"`
	Name             string             `json:"name"`
	SourceType       string             `json:"source_type"` // public_acme, internal_ca, imported
	ACMEAccountID    string             `json:"acme_account_id,omitempty"`
	DNSProviderID    string             `json:"dns_provider_id,omitempty"`
	IssuingCAID      string             `json:"issuing_ca_id,omitempty"`
	Profile          string             `json:"profile"` // tls_server, tls_client, domain_controller, nps_radius, exchange_mail
	CommonName       string             `json:"common_name"`
	SANDNS           []string           `json:"san_dns"`
	SANIPs           []string           `json:"san_ips,omitempty"`
	SANEmails        []string           `json:"san_emails,omitempty"`
	SubjectOrg       string             `json:"subject_org,omitempty"`
	SubjectOU        string             `json:"subject_ou,omitempty"`
	SubjectCountry   string             `json:"subject_country,omitempty"`
	SubjectLocality  string             `json:"subject_locality,omitempty"`
	Owner            string             `json:"owner,omitempty"`
	Notes            string             `json:"notes,omitempty"`
	KeyAlgorithm     string             `json:"key_algorithm"`
	RenewBeforeDays  int                `json:"renew_before_days"`
	SerialNumber     string             `json:"serial_number"`
	ThumbprintSHA256 string             `json:"thumbprint_sha256"`
	ThumbprintSHA1   string             `json:"thumbprint_sha1"`
	CertPEM          string             `json:"cert_pem"`
	ChainPEM         string             `json:"chain_pem"`
	PrivateKeySealed *crypto.SealedBlob `json:"private_key_sealed,omitempty"`
	Status           string             `json:"status"` // pending, issued, expiring_soon, expired, revoked, error
	RevokedAt        *time.Time         `json:"revoked_at,omitempty"`
	RevocationReason int                `json:"revocation_reason,omitempty"`
	NotBefore        time.Time          `json:"not_before"`
	NotAfter         time.Time          `json:"not_after"`
	LastRenewedAt    *time.Time         `json:"last_renewed_at,omitempty"`
	LastError        string             `json:"last_error,omitempty"`
	CreatedAt        time.Time          `json:"created_at"`
	// RenewedByID zeigt auf das Nachfolgezertifikat; RevokeAt sperrt das ersetzte Zertifikat zu diesem Zeitpunkt (superseded).
	RenewedByID string     `json:"renewed_by_id,omitempty"`
	RevokeAt    *time.Time `json:"revoke_at,omitempty"`
	// Renewable wird nicht gespeichert, sondern nur für API-Antworten berechnet (scrubCert), da der Schlüssel dort fehlt.
	Renewable bool `json:"renewable,omitempty"`
}

// ACMEServerAccount ist ein Konto eines Clients am internen ACME-Server bzw. Public-Proxy (RFC 8555 §7.3).
// Gespeichert wird nur der öffentliche Schlüssel (JWK); Orders und Nonces bleiben im Speicher.
type ACMEServerAccount struct {
	ID         string          `json:"id"`
	TenantID   string          `json:"tenant_id"`
	CASlug     string          `json:"ca_slug"` // Verzeichnis-Pfad: Sub-CA-Slug bzw. public/<dnsProviderID>
	EABKID     string          `json:"eab_kid,omitempty"`
	JWK        json.RawMessage `json:"jwk"`
	Thumbprint string          `json:"thumbprint"`
	CreatedAt  time.Time       `json:"created_at"`
}

type EABToken struct {
	ID                     string             `json:"id"`
	TenantID               string             `json:"tenant_id"`
	IssuingCAID            string             `json:"issuing_ca_id"`
	DNSProviderID          string             `json:"dns_provider_id,omitempty"` // gesetzt = Token gilt für den Public-ACME-Proxy dieses Providers
	Description            string             `json:"description"`
	KID                    string             `json:"kid"`
	HMACSecretSealed       *crypto.SealedBlob `json:"hmac_secret_sealed"`
	AllowedDomains         []string           `json:"allowed_domains"`
	AllowedSourceCIDRs     []string           `json:"allowed_source_cidrs"`
	AllowPreauthorized     bool               `json:"allow_preauthorized"`
	BoundAccountThumbprint string             `json:"bound_account_thumbprint,omitempty"`
	ExpiresAt              *time.Time         `json:"expires_at,omitempty"`
	Revoked                bool               `json:"revoked"`
	CreatedAt              time.Time          `json:"created_at"`
}

type CRLPublisher struct {
	ID                string             `json:"id"`
	TenantID          string             `json:"tenant_id"`
	CAID              string             `json:"ca_id"`
	Name              string             `json:"name"`
	PublisherType     string             `json:"publisher_type"` // sftp_scp, s3_blob, smb_share, ad_ldap_cdp, webhook_rest
	Formats           []string           `json:"formats"`
	ConfigJSON        json.RawMessage    `json:"config_json"`
	CredentialsSealed *crypto.SealedBlob `json:"credentials_sealed,omitempty"`
	RelayAgentID      string             `json:"relay_agent_id,omitempty"`
	LastPublishedAt   *time.Time         `json:"last_published_at,omitempty"`
	LastStatus        string             `json:"last_status,omitempty"`
	Enabled           bool               `json:"enabled"`
	CreatedAt         time.Time          `json:"created_at"`
}

type Agent struct {
	ID                  string    `json:"id"`
	TenantID            string    `json:"tenant_id"`
	Name                string    `json:"name"`
	Hostname            string    `json:"hostname"`
	OSArch              string    `json:"os_arch"`
	Version             string    `json:"version"`
	Capabilities        []string  `json:"capabilities"`
	IsSiteRelay         bool      `json:"is_site_relay"`
	MTLSCertThumbprint  string    `json:"mtls_cert_thumbprint,omitempty"`
	EnrollmentTokenHash string    `json:"enrollment_token_hash,omitempty"`
	Status              string    `json:"status"` // pending, online, offline
	LastSeenAt          time.Time `json:"last_seen_at"`
	CreatedAt           time.Time `json:"created_at"`
}

type Target struct {
	ID                string             `json:"id"`
	TenantID          string             `json:"tenant_id"`
	Name              string             `json:"name"`
	ConnectorType     string             `json:"connector_type"`
	ExecutionMode     string             `json:"execution_mode"` // direct, agent_local, site_relay
	AgentID           string             `json:"agent_id,omitempty"`
	ConfigJSON        json.RawMessage    `json:"config_json"`
	CredentialsSealed *crypto.SealedBlob `json:"credentials_sealed,omitempty"`
	AssignedCertID    string             `json:"assigned_cert_id,omitempty"`
	LastDeployedAt    *time.Time         `json:"last_deployed_at,omitempty"`
	LastDeployStatus  string             `json:"last_deploy_status,omitempty"`
	Enabled           bool               `json:"enabled"`
	CreatedAt         time.Time          `json:"created_at"`
}

type AgentJob struct {
	ID            string          `json:"id"`
	TenantID      string          `json:"tenant_id"`
	AgentID       string          `json:"agent_id"`
	JobType       string          `json:"job_type"` // deploy_cert, publish_crl, tls_probe, agent_update
	ConnectorType string          `json:"connector_type,omitempty"`
	PayloadJSON   json.RawMessage `json:"payload_json,omitempty"`
	// PayloadSealed hält die Nutzlast (inkl. Private Key & Zugangsdaten) mandantenverschlüsselt im Ruhezustand.
	PayloadSealed *crypto.SealedBlob `json:"payload_sealed,omitempty"`
	LeasedAt      *time.Time         `json:"leased_at,omitempty"`
	State         string             `json:"state"` // queued, leased, completed, failed, expired
	ResultMessage string             `json:"result_message,omitempty"`
	CreatedAt     time.Time          `json:"created_at"`
	CompletedAt   *time.Time         `json:"completed_at,omitempty"`
}

type MonitoredEndpoint struct {
	ID                 string     `json:"id"`
	TenantID           string     `json:"tenant_id"`
	TargetID           string     `json:"target_id,omitempty"`
	ExpectedCertID     string     `json:"expected_cert_id,omitempty"`
	RelayAgentID       string     `json:"relay_agent_id,omitempty"`
	Name               string     `json:"name"`
	Host               string     `json:"host"`
	Port               int        `json:"port"`
	Protocol           string     `json:"protocol"` // https, ldaps, smtp_starttls, smtps, imap_starttls, imaps, rdp_tls
	SNI                string     `json:"sni,omitempty"`
	ObservedThumbprint string     `json:"observed_thumbprint,omitempty"`
	ObservedNotAfter   *time.Time `json:"observed_not_after,omitempty"`
	DaysRemaining      int        `json:"days_remaining"`
	ThumbprintMatches  bool       `json:"thumbprint_matches"`
	ChainValid         bool       `json:"chain_valid"`
	LastCheckedAt      *time.Time `json:"last_checked_at,omitempty"`
	HealthState        string     `json:"health_state"` // unknown, healthy, warning, critical, unreachable
	LastError          string     `json:"last_error,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
}

type Incident struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	DedupKey string `json:"dedup_key"`
	Severity string `json:"severity"` // info, warning, critical
	Title    string `json:"title"`
	Details  string `json:"details"`
	// TitleText/DetailsText: übersetzbare Fassung; Title/Details enthalten den Text in der Standardsprache.
	TitleText         *I18nText  `json:"title_text,omitempty"`
	DetailsText       *I18nText  `json:"details_text,omitempty"`
	State             string     `json:"state"` // open, acknowledged, resolved
	ExternalTicketRef string     `json:"external_ticket_ref,omitempty"`
	OpenedAt          time.Time  `json:"opened_at"`
	ResolvedAt        *time.Time `json:"resolved_at,omitempty"`
}

type AlertChannelConfig struct {
	TenantID         string    `json:"tenant_id"`
	TeamsWebhookURL  string    `json:"teams_webhook_url"`
	TicketHookURL    string    `json:"ticket_hook_url"`
	TicketHMACKey    string    `json:"ticket_hmac_key,omitempty"`
	SMTPHostPort     string    `json:"smtp_host_port"`
	SMTPFrom         string    `json:"smtp_from"`
	SMTPTo           []string  `json:"smtp_to"`
	M365Enabled      bool      `json:"m365_enabled"`
	M365TenantID     string    `json:"m365_tenant_id"`
	M365ClientID     string    `json:"m365_client_id"`
	M365ClientSecret string    `json:"m365_client_secret,omitempty"`
	M365SenderUPN    string    `json:"m365_sender_upn"`
	M365Recipients   []string  `json:"m365_recipients"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type SSOProviderConfig struct {
	ADEnabled          bool      `json:"ad_enabled"`
	ADLDAPSHostPort    string    `json:"ad_ldaps_host_port"`
	ADDomainSuffix     string    `json:"ad_domain_suffix"`
	ADInsecureSkipTLS  bool      `json:"ad_insecure_skip_tls"`
	ADDefaultTenantID  string    `json:"ad_default_tenant_id"`
	ADDefaultRole      string    `json:"ad_default_role"`
	EntraEnabled       bool      `json:"entra_enabled"`
	EntraTenantID      string    `json:"entra_tenant_id"`
	EntraClientID      string    `json:"entra_client_id"`
	EntraClientSecret  string    `json:"entra_client_secret,omitempty"`
	EntraRedirectURL   string    `json:"entra_redirect_url"`
	EntraDefaultTenant string    `json:"entra_default_tenant_id"`
	EntraDefaultRole   string    `json:"entra_default_role"`
	UpdatedAt          time.Time `json:"updated_at"`
}

type ADEnrollmentConfig struct {
	TenantID              string    `json:"tenant_id"`
	IssuingCAID           string    `json:"issuing_ca_id"`
	AllowComputerTemplate bool      `json:"allow_computer_template"`
	AllowUserTemplate     bool      `json:"allow_user_template"`
	AllowDCTemplate       bool      `json:"allow_dc_template"`
	EmbedSIDExtension     bool      `json:"embed_sid_extension"`
	ValidityDays          int       `json:"validity_days"`
	ProvisionerUser       string    `json:"provisioner_user"`
	ProvisionerPassHash   string    `json:"provisioner_pass_hash,omitempty"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// SystemRuntimeSettings speichert schaltbare PKI-Module, Listener-Ports und Betriebsparameter in der Datenbank.
type SystemRuntimeSettings struct {
	PublicACMEEnabled        bool   `json:"public_acme_enabled"`
	InternalPKIEnabled       bool   `json:"internal_pki_enabled"`
	WinCAEnabled             bool   `json:"win_ca_enabled"`
	AdminListenAddr          string `json:"admin_listen_addr"`
	EnrollListenAddr         string `json:"enroll_listen_addr"`
	CRLListenAddr            string `json:"crl_listen_addr"`
	WinCAListenAddr          string `json:"win_ca_listen_addr"`
	AgentListenAddr          string `json:"agent_listen_addr"`
	AdminIPAllowlistCSV      string `json:"admin_ip_allowlist_csv"`
	ACMEIPAllowlistCSV       string `json:"acme_ip_allowlist_csv"`
	WinCAIPAllowlistCSV      string `json:"win_ca_ip_allowlist_csv"`
	AgentIPAllowlistCSV      string `json:"agent_ip_allowlist_csv"`
	CRLIPAllowlistCSV        string `json:"crl_ip_allowlist_csv"`
	BaseDomain               string `json:"base_domain"`
	PublicCRLBaseURL         string `json:"public_crl_base_url"`
	RateLimitRPS             int    `json:"rate_limit_rps"`
	BruteforceMaxAttempts    int    `json:"bruteforce_max_attempts"`
	BruteforceLockoutMinutes int    `json:"bruteforce_lockout_minutes"`
	BackupScheduleHours      int    `json:"backup_schedule_hours"`
	BackupRetentionDays      int    `json:"backup_retention_days"`
	// ACMEDNSResolver: DNS-Server (host[:port]) für dns-01-Prüfungen des internen ACME; leer = System-Resolver.
	ACMEDNSResolver string `json:"acme_dns_resolver,omitempty"`
	// DNSZoneServers: eigener DNS-Server je Zone (Split-DNS); gilt für die Zone und alle Namen darunter.
	DNSZoneServers []DNSZoneServer `json:"dns_zone_servers,omitempty"`
	// RevokeReplacedAfterDays: automatisch ersetzte Zertifikate nach so vielen Tagen sperren (0 = nicht sperren).
	RevokeReplacedAfterDays int       `json:"revoke_replaced_after_days"`
	UpdatedAt               time.Time `json:"updated_at"`
}

// DNSZoneServer ordnet einer DNS-Zone einen DNS-Server (host[:port]) zu.
type DNSZoneServer struct {
	Zone   string `json:"zone"`
	Server string `json:"server"`
}

// DNSServerFor liefert den DNS-Server für einen Namen: den der längsten passenden Zone, sonst ACMEDNSResolver
// (leer = System-Resolver).
func (s SystemRuntimeSettings) DNSServerFor(name string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	best, server := -1, s.ACMEDNSResolver
	for _, z := range s.DNSZoneServers {
		zone := strings.TrimSuffix(strings.ToLower(z.Zone), ".")
		if (name == zone || strings.HasSuffix(name, "."+zone)) && len(zone) > best {
			best, server = len(zone), z.Server
		}
	}
	return server
}

// ACMEOpenAccess erlaubt ACME-Konten ohne EAB – nur aus AllowedCIDRs und nur für AllowedDomains (beides Pflicht).
type ACMEOpenAccess struct {
	AllowedDomains []string `json:"allowed_domains"`
	AllowedCIDRs   []string `json:"allowed_cidrs"`
}
