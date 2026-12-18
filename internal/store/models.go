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
	AgentUpdatePolicy string             `json:"agent_update_policy"` // manual (default) or window
	// AgentUpdateWindowStart ("HH:MM", server time) and AgentUpdateWindowHours bound automatic agent updates.
	AgentUpdateWindowStart string    `json:"agent_update_window_start,omitempty"`
	AgentUpdateWindowHours int       `json:"agent_update_window_hours,omitempty"`
	IPAllowlist            []string  `json:"ip_allowlist"`
	Active                 bool      `json:"active"`
	CreatedAt              time.Time `json:"created_at"`
}

type User struct {
	ID               string             `json:"id"`
	TenantID         string             `json:"tenant_id,omitempty"` // leer = Global MSP User
	Username         string             `json:"username"`
	Email            string             `json:"email"`
	AuthSource       string             `json:"auth_source"` // local, ad_ldaps, entra_oidc
	EntraOID         string             `json:"entra_oid,omitempty"`
	PasswordHash     string             `json:"password_hash,omitempty"`
	TOTPSecretSealed *crypto.SealedBlob `json:"totp_secret_sealed,omitempty"`
	TOTPEnabled      bool               `json:"totp_enabled"`
	GlobalRole       string             `json:"global_role,omitempty"`
	TenantRole       string             `json:"tenant_role,omitempty"`
	Disabled         bool               `json:"disabled"`
	// TokenVersion is incremented on the server on security-relevant changes (password, roles, tenant, MFA, lock)
	// and immediately invalidates all previously issued session tokens.
	TokenVersion int `json:"token_version"`
	// MustChangePassword enforces a password change before any further action (bootstrap/admin-set passwords).
	MustChangePassword bool `json:"must_change_password,omitempty"`
	// RecoveryCodeHashes: SHA-256 of the not yet used one-time recovery codes (lost MFA).
	RecoveryCodeHashes []string `json:"recovery_code_hashes,omitempty"`
	// TOTPLastStep: last accepted TOTP time step – prevents reuse of a code.
	TOTPLastStep int64      `json:"totp_last_step,omitempty"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

type CertificateAuthority struct {
	ID                         string             `json:"id"`
	TenantID                   string             `json:"tenant_id"`
	ParentCAID                 string             `json:"parent_ca_id,omitempty"`
	Slug                       string             `json:"slug"`
	CommonName                 string             `json:"common_name"`
	CAType                     string             `json:"ca_type"`       // root, issuing_subca, external_csr_subca
	KeyAlgorithm               string             `json:"key_algorithm"` // RSA-4096, ECDSA-P256, ECDSA-P384
	Status                     string             `json:"status"`        // pending_csr, active, locked_offline, revoked
	CertPEM                    string             `json:"cert_pem,omitempty"`
	ChainPEM                   string             `json:"chain_pem,omitempty"`
	CSRPEM                     string             `json:"csr_pem,omitempty"`
	PrivateKeySealed           *crypto.SealedBlob `json:"private_key_sealed"`
	CRLNumber                  int64              `json:"crl_number"`
	CRLValidityHours           int                `json:"crl_validity_hours"`
	CustomCRLURLs              []string           `json:"custom_crl_urls,omitempty"` // replaces the default CDP of the issued certificates
	CustomOCSPURLs             []string           `json:"custom_ocsp_urls,omitempty"`
	CustomAIAURLs              []string           `json:"custom_aia_urls,omitempty"`
	NameConstraintsDNS         []string           `json:"name_constraints_dns,omitempty"`
	NameConstraintsExcludedDNS []string           `json:"name_constraints_excluded_dns,omitempty"`
	NameConstraintsIPs         []string           `json:"name_constraints_ips,omitempty"`
	NameConstraintsExcludedIPs []string           `json:"name_constraints_excluded_ips,omitempty"`
	NameConstraintsEmails      []string           `json:"name_constraints_emails,omitempty"`
	Purpose                    string             `json:"purpose,omitempty"` // "", "general", "tls_server", "tls_client_ad", "code_signing"
	MaxLeafValidityDays        int                `json:"max_leaf_validity_days,omitempty"`
	RootCRLDER                 []byte             `json:"root_crl_der,omitempty"`     // cached DER CRL signed by the root CA when unlocked
	ACMEOpenAccess             *ACMEOpenAccess    `json:"acme_open_access,omitempty"` // nil = ACME only with EAB
	OCSPResponderCertPEM       string             `json:"ocsp_responder_cert_pem,omitempty"`
	OCSPResponderKeySealed     *crypto.SealedBlob `json:"ocsp_responder_key_sealed,omitempty"`
	OCSPResponderNotAfter      *time.Time         `json:"ocsp_responder_not_after,omitempty"`
	RevokedAt                  *time.Time         `json:"revoked_at,omitempty"`
	RevocationReason           int                `json:"revocation_reason,omitempty"`
	NotBefore                  time.Time          `json:"not_before"`
	NotAfter                   time.Time          `json:"not_after"`
	CreatedAt                  time.Time          `json:"created_at"`
}

type DNSProvider struct {
	ID                        string             `json:"id"`
	TenantID                  string             `json:"tenant_id"`
	Name                      string             `json:"name"`
	ProviderCode              string             `json:"provider_code"` // cloudflare, azure, route53, hetzner, rfc2136, infoblox, powerdns, webhook
	ChallengeAliasDomain      string             `json:"challenge_alias_domain,omitempty"`
	AllowedDomains            []string           `json:"allowed_domains,omitempty"`
	CredentialsSealed         *crypto.SealedBlob `json:"credentials_sealed"`
	PropagationTimeoutSeconds int                `json:"propagation_timeout_seconds"`
	ACMEAccountID             string             `json:"acme_account_id,omitempty"`  // public account for the ACME proxy
	ACMEOpenAccess            *ACMEOpenAccess    `json:"acme_open_access,omitempty"` // nil = proxy only with EAB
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
	PreferredChain   string             `json:"preferred_chain,omitempty"` // issuer CN of the topmost chain certificate (RFC 8555 §7.4.2)
	CreatedAt        time.Time          `json:"created_at"`
}

type Certificate struct {
	ID                    string             `json:"id"`
	TenantID              string             `json:"tenant_id"`
	Name                  string             `json:"name"`
	SourceType            string             `json:"source_type"` // public_acme, internal_ca, imported
	ACMEAccountID         string             `json:"acme_account_id,omitempty"`
	FallbackACMEAccountID string             `json:"fallback_acme_account_id,omitempty"` // second CA after repeated renewal failures
	DNSProviderID         string             `json:"dns_provider_id,omitempty"`
	IssuingCAID           string             `json:"issuing_ca_id,omitempty"`
	Profile               string             `json:"profile"` // tls_server, tls_client, domain_controller, nps_radius, exchange_mail
	CommonName            string             `json:"common_name"`
	SANDNS                []string           `json:"san_dns"`
	SANIPs                []string           `json:"san_ips,omitempty"`
	SANEmails             []string           `json:"san_emails,omitempty"`
	SubjectOrg            string             `json:"subject_org,omitempty"`
	SubjectOU             string             `json:"subject_ou,omitempty"`
	SubjectCountry        string             `json:"subject_country,omitempty"`
	SubjectLocality       string             `json:"subject_locality,omitempty"`
	Owner                 string             `json:"owner,omitempty"`
	Notes                 string             `json:"notes,omitempty"`
	KeyAlgorithm          string             `json:"key_algorithm"`
	RenewBeforeDays       int                `json:"renew_before_days"`
	SerialNumber          string             `json:"serial_number"`
	ThumbprintSHA256      string             `json:"thumbprint_sha256"`
	ThumbprintSHA1        string             `json:"thumbprint_sha1"`
	CertPEM               string             `json:"cert_pem"`
	ChainPEM              string             `json:"chain_pem"`
	PrivateKeySealed      *crypto.SealedBlob `json:"private_key_sealed,omitempty"`
	Status                string             `json:"status"` // pending, issued, renewed, expired, revoked, error
	RevokedAt             *time.Time         `json:"revoked_at,omitempty"`
	RevocationReason      int                `json:"revocation_reason,omitempty"`
	NotBefore             time.Time          `json:"not_before"`
	NotAfter              time.Time          `json:"not_after"`
	LastRenewedAt         *time.Time         `json:"last_renewed_at,omitempty"`
	LastError             string             `json:"last_error,omitempty"`
	CreatedAt             time.Time          `json:"created_at"`
	// RenewedByID points to the successor certificate; RevokeAt revokes the replaced certificate at that time (superseded).
	RenewedByID          string     `json:"renewed_by_id,omitempty"`
	ReplacesCertID       string     `json:"replaces_cert_id,omitempty"`
	ACMEProfile          string     `json:"acme_profile,omitempty"`
	RevokeAt             *time.Time `json:"revoke_at,omitempty"`
	RenewalFailCount     int        `json:"renewal_fail_count,omitempty"`
	NextRenewalAttemptAt *time.Time `json:"next_renewal_attempt_at,omitempty"`
	ARIWindowStart       *time.Time `json:"ari_window_start,omitempty"`
	ARIWindowEnd         *time.Time `json:"ari_window_end,omitempty"`
	ARINextPollAt        *time.Time `json:"ari_next_poll_at,omitempty"`
	ARIExplanationURL    string     `json:"ari_explanation_url,omitempty"`
	// ManagedBy marks special-purpose certificates (e.g. "agent_mtls") excluded from generic leaf auto-renewal.
	ManagedBy string `json:"managed_by,omitempty"`
	// Renewable is not stored but only computed for API responses (scrubCert), because the key is missing there.
	Renewable bool `json:"renewable,omitempty"`
	// NextRenewalAt is computed like Renewable: when the scheduler renews this certificate (threshold or ARI window).
	NextRenewalAt *time.Time `json:"next_renewal_at,omitempty"`
}

// ACMEServerAccount is a client account at the internal ACME server or public proxy (RFC 8555 §7.3).
// Only the public key (JWK) is stored; orders and nonces stay in memory.
type ACMEServerAccount struct {
	ID                  string          `json:"id"`
	TenantID            string          `json:"tenant_id"`
	CASlug              string          `json:"ca_slug"` // Directory path: sub-CA slug or public/<dnsProviderID>
	EABKID              string          `json:"eab_kid,omitempty"`
	JWK                 json.RawMessage `json:"jwk"`
	Thumbprint          string          `json:"thumbprint"`
	PreviousThumbprints []string        `json:"previous_thumbprints,omitempty"` // keys before key changes (dns-persist-01 records)
	Contact             []string        `json:"contact,omitempty"`
	Deactivated         bool            `json:"deactivated,omitempty"`
	CreatedAt           time.Time       `json:"created_at"`
}

type EABToken struct {
	ID                     string             `json:"id"`
	TenantID               string             `json:"tenant_id"`
	IssuingCAID            string             `json:"issuing_ca_id"`
	DNSProviderID          string             `json:"dns_provider_id,omitempty"` // set = the token applies to the public ACME proxy of this provider
	ACMEAccountID          string             `json:"acme_account_id,omitempty"` // optional override of the DNS provider's default public ACME account
	Description            string             `json:"description"`
	KID                    string             `json:"kid"`
	HMACSecretSealed       *crypto.SealedBlob `json:"hmac_secret_sealed"`
	AllowedDomains         []string           `json:"allowed_domains"`
	AllowedSourceCIDRs     []string           `json:"allowed_source_cidrs"`
	AllowPreauthorized     bool               `json:"allow_preauthorized"`
	AllowWildcards         bool               `json:"allow_wildcards,omitempty"`
	MaxCertsPerHour        int                `json:"max_certs_per_hour,omitempty"`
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
	// LastStatus is "ok", "error" or "queued_for_agent:<job>"; LastText says what happened (translated at the API
	// boundary into LastMessage, which is never stored).
	LastStatus  string    `json:"last_status,omitempty"`
	LastText    *I18nText `json:"last_text,omitempty"`
	LastMessage string    `json:"last_message,omitempty"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
}

type Agent struct {
	ID                     string       `json:"id"`
	TenantID               string       `json:"tenant_id"`
	Name                   string       `json:"name"`
	Hostname               string       `json:"hostname"`
	OSArch                 string       `json:"os_arch"`
	Version                string       `json:"version"`
	Capabilities           []string     `json:"capabilities"`
	IsSiteRelay            bool         `json:"is_site_relay"`
	IssuingCAID            string       `json:"issuing_ca_id,omitempty"`
	MTLSCertThumbprint     string       `json:"mtls_cert_thumbprint,omitempty"`
	NextMTLSCertThumbprint string       `json:"next_mtls_cert_thumbprint,omitempty"`
	EnrollmentTokenHash    string       `json:"enrollment_token_hash,omitempty"`
	Status                 string       `json:"status"`    // pending, online, offline
	Container              bool         `json:"container"` // runs as container image: updated with a new image, never by AutoCert
	Update                 *AgentUpdate `json:"update,omitempty"`
	LastSeenAt             time.Time    `json:"last_seen_at"`
	CreatedAt              time.Time    `json:"created_at"`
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
	// LastDeployStatus is "ok", "error" or "queued_for_agent:<job>"; LastDeployText says what happened (translated at
	// the API boundary into LastDeployMessage, which is never stored).
	LastDeployStatus  string    `json:"last_deploy_status,omitempty"`
	LastDeployText    *I18nText `json:"last_deploy_text,omitempty"`
	LastDeployMessage string    `json:"last_deploy_message,omitempty"`
	// DeployedCertID is the certificate the last successful deployment installed; differs from AssignedCertID while a
	// new certificate is not rolled out yet. DeployedThumbprint is its SHA-1 thumbprint (Windows certificate store).
	DeployedCertID     string    `json:"deployed_cert_id,omitempty"`
	DeployedThumbprint string    `json:"deployed_thumbprint,omitempty"`
	DeployFailCount    int       `json:"deploy_fail_count,omitempty"`
	Enabled            bool      `json:"enabled"`
	CreatedAt          time.Time `json:"created_at"`
}

type AgentJob struct {
	ID            string          `json:"id"`
	TenantID      string          `json:"tenant_id"`
	AgentID       string          `json:"agent_id"`
	TargetID      string          `json:"target_id,omitempty"`
	JobType       string          `json:"job_type"` // deploy_cert, publish_crl, tls_probe, agent_update
	ConnectorType string          `json:"connector_type,omitempty"`
	CertID        string          `json:"cert_id,omitempty"` // deploy_cert: the certificate in the payload
	PayloadJSON   json.RawMessage `json:"payload_json,omitempty"`
	// PayloadSealed keeps the payload (including private key & credentials) tenant-encrypted at rest.
	PayloadSealed *crypto.SealedBlob `json:"payload_sealed,omitempty"`
	Attempts      int                `json:"attempts,omitempty"`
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
	HostnameValid      bool       `json:"hostname_valid"`
	TLSVersion         string     `json:"tls_version,omitempty"`
	CipherSuite        string     `json:"cipher_suite,omitempty"`
	KeyExchange        string     `json:"key_exchange,omitempty"`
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
	// TitleText/DetailsText: translatable version; Title/Details contain the text in the default language.
	TitleText         *I18nText  `json:"title_text,omitempty"`
	DetailsText       *I18nText  `json:"details_text,omitempty"`
	State             string     `json:"state"` // open, acknowledged, resolved
	ExternalTicketRef string     `json:"external_ticket_ref,omitempty"`
	OpenedAt          time.Time  `json:"opened_at"`
	ResolvedAt        *time.Time `json:"resolved_at,omitempty"`
}

type AlertChannelConfig struct {
	TenantID               string             `json:"tenant_id"`
	TeamsWebhookURL        string             `json:"teams_webhook_url,omitempty"`
	TeamsWebhookSealed     *crypto.SealedBlob `json:"teams_webhook_sealed,omitempty"`
	TicketHookURL          string             `json:"ticket_hook_url,omitempty"`
	TicketHookSealed       *crypto.SealedBlob `json:"ticket_hook_sealed,omitempty"`
	TicketHMACKey          string             `json:"ticket_hmac_key,omitempty"`
	TicketHMACKeySealed    *crypto.SealedBlob `json:"ticket_hmac_key_sealed,omitempty"`
	SMTPHostPort           string             `json:"smtp_host_port"`
	SMTPFrom               string             `json:"smtp_from"`
	SMTPTo                 []string           `json:"smtp_to"`
	M365Enabled            bool               `json:"m365_enabled"`
	M365TenantID           string             `json:"m365_tenant_id"`
	M365ClientID           string             `json:"m365_client_id"`
	M365ClientSecret       string             `json:"m365_client_secret,omitempty"`
	M365ClientSecretSealed *crypto.SealedBlob `json:"m365_client_secret_sealed,omitempty"`
	M365SenderUPN          string             `json:"m365_sender_upn"`
	M365Recipients         []string           `json:"m365_recipients"`
	UpdatedAt              time.Time          `json:"updated_at"`
}

type SSOProviderConfig struct {
	ADEnabled               bool               `json:"ad_enabled"`
	ADLDAPSHostPort         string             `json:"ad_ldaps_host_port"`
	ADDomainSuffix          string             `json:"ad_domain_suffix"`
	ADInsecureSkipTLS       bool               `json:"ad_insecure_skip_tls"`
	ADDefaultTenantID       string             `json:"ad_default_tenant_id"`
	ADDefaultRole           string             `json:"ad_default_role"`
	EntraEnabled            bool               `json:"entra_enabled"`
	EntraTenantID           string             `json:"entra_tenant_id"`
	EntraClientID           string             `json:"entra_client_id"`
	EntraClientSecret       string             `json:"entra_client_secret,omitempty"`
	EntraClientSecretSealed *crypto.SealedBlob `json:"entra_client_secret_sealed,omitempty"`
	EntraRedirectURL        string             `json:"entra_redirect_url"`
	EntraDefaultTenant      string             `json:"entra_default_tenant_id"`
	EntraDefaultRole        string             `json:"entra_default_role"`
	UpdatedAt               time.Time          `json:"updated_at"`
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

// SystemRuntimeSettings stores switchable PKI modules, listener ports and operating parameters in the database.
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
	// ACMEDNSResolver: DNS server (host[:port]) for dns-01 checks of the internal ACME; empty = system resolver.
	ACMEDNSResolver string `json:"acme_dns_resolver,omitempty"`
	// DNSZoneServers: own DNS server per zone (split DNS); applies to the zone and all names below it.
	DNSZoneServers []DNSZoneServer `json:"dns_zone_servers,omitempty"`
	// RevokeReplacedAfterDays: revoke automatically replaced certificates after this many days (0 = do not revoke).
	RevokeReplacedAfterDays int `json:"revoke_replaced_after_days"`
	// HSTSIncludeSubDomains controls "; includeSubDomains" on the admin HSTS header (nil defaults to true).
	HSTSIncludeSubDomains *bool     `json:"hsts_include_subdomains,omitempty"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// DNSZoneServer maps a DNS zone to a DNS server (host[:port]).
type DNSZoneServer struct {
	Zone   string `json:"zone"`
	Server string `json:"server"`
}

// DNSServerFor returns the DNS server for a name: the one of the longest matching zone, otherwise ACMEDNSResolver
// (empty = system resolver).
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

// ACMEOpenAccess allows ACME accounts without EAB – only from AllowedCIDRs and only for AllowedDomains (both mandatory).
type ACMEOpenAccess struct {
	AllowedDomains []string `json:"allowed_domains"`
	AllowedCIDRs   []string `json:"allowed_cidrs"`
	AllowWildcards bool     `json:"allow_wildcards,omitempty"`
}

// ESTProfile is an RFC 7030 enrollment endpoint /.well-known/est/<Label>/ of a tenant. Clients authenticate with
// HTTP Basic (user = Label); certificates come from IssuingCAID and may only name AllowedDomains.
type ESTProfile struct {
	ID             string    `json:"id"`
	TenantID       string    `json:"tenant_id"`
	Label          string    `json:"label"`
	Description    string    `json:"description,omitempty"`
	IssuingCAID    string    `json:"issuing_ca_id"`
	ValidityDays   int       `json:"validity_days"`
	CertProfile    string    `json:"cert_profile,omitempty"` // tls_server (default), tls_client or tls_server_client
	AllowedDomains []string  `json:"allowed_domains"`
	PasswordHash   string    `json:"password_hash"` // never sent to clients: handlers answer with a view without it
	CreatedAt      time.Time `json:"created_at"`
}

// AgentUpdate is the state of the last requested agent update. It ends when the agent reports the new version
// (the record is removed) or fails (State "failed" with a reason).
type AgentUpdate struct {
	Version string    `json:"version"`
	State   string    `json:"state"` // pending, failed
	Text    *I18nText `json:"text,omitempty"`
	JobID   string    `json:"job_id,omitempty"`
	At      time.Time `json:"at"`
}
