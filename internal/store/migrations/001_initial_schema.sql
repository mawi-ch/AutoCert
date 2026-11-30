-- =============================================================================
-- AutoCert PostgreSQL 17 Initial Schema mit strikter Mandanten-Isolation (RLS)
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. Mandanten (Tenants) mit eigenem KEK-umhülltem Data Encryption Key (DEK)
CREATE TABLE IF NOT EXISTS tenants (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug            TEXT NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
    name            TEXT NOT NULL,
    contact_email   TEXT NOT NULL,
    wrapped_dek     JSONB NOT NULL, -- SealedBlob (AES-256-GCM mit Master-KEK)
    agent_update_policy TEXT NOT NULL DEFAULT 'maintenance_window'
        CHECK (agent_update_policy IN ('auto_window', 'maintenance_window', 'manual_approval', 'pinned')),
    ip_allowlist    TEXT[] NOT NULL DEFAULT '{}',
    active          BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Benutzer & Identitätsquellen (Lokal + MFA, Active Directory LDAPS, Entra ID OIDC)
CREATE TABLE IF NOT EXISTS users (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID REFERENCES tenants(id) ON DELETE CASCADE, -- NULL = Global MSP User
    username            TEXT NOT NULL UNIQUE,
    email               TEXT NOT NULL,
    auth_source         TEXT NOT NULL CHECK (auth_source IN ('local', 'ad_ldaps', 'entra_oidc')),
    password_hash       TEXT,           -- Argon2id PHC (nur für 'local')
    totp_secret_sealed  JSONB,          -- Verschlüsseltes RFC-6238 TOTP-Secret
    totp_enabled        BOOLEAN NOT NULL DEFAULT FALSE,
    global_role         TEXT CHECK (global_role IN ('GlobalSuperAdmin', 'GlobalAuditor')),
    tenant_role         TEXT CHECK (tenant_role IN ('TenantAdmin', 'PKIOperator', 'DeployOperator', 'TenantAuditor')),
    disabled            BOOLEAN NOT NULL DEFAULT FALSE,
    last_login_at       TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Mandantenspezifische AD / Entra ID Auth-Konfigurationen
CREATE TABLE IF NOT EXISTS identity_providers (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    provider_type   TEXT NOT NULL CHECK (provider_type IN ('ad_ldaps', 'entra_oidc')),
    config_json     JSONB NOT NULL,      -- URL, BaseDN, GroupMappings, ClientID, TenantID
    secret_sealed   JSONB,               -- Bind-Passwort oder Client-Secret (Envelope-verschlüsselt)
    relay_agent_id  UUID,                -- Optional: LDAPS über Site-Relay im Kundennetz prüfen
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Interne CAs & Sub-CAs (Eigene 2-stufige PKI + Externe/AD-CS Sub-CA via CSR)
CREATE TABLE IF NOT EXISTS certificate_authorities (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    parent_ca_id            UUID REFERENCES certificate_authorities(id) ON DELETE RESTRICT,
    slug                    TEXT NOT NULL,
    common_name             TEXT NOT NULL,
    ca_type                 TEXT NOT NULL CHECK (ca_type IN ('root', 'issuing_subca', 'external_csr_subca')),
    key_algorithm           TEXT NOT NULL CHECK (key_algorithm IN ('RSA-4096', 'ECDSA-P256', 'ECDSA-P384')),
    status                  TEXT NOT NULL CHECK (status IN ('pending_csr', 'active', 'locked_offline', 'revoked')),
    cert_pem                TEXT,
    chain_pem               TEXT,
    csr_pem                 TEXT,
    private_key_sealed      JSONB NOT NULL, -- Root: Passphrase+DEK; Sub-CA: DEK
    crl_number              BIGINT NOT NULL DEFAULT 1,
    crl_validity_hours      INT NOT NULL DEFAULT 24,
    name_constraints_dns    TEXT[] NOT NULL DEFAULT '{}',
    not_before              TIMESTAMPTZ,
    not_after               TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, slug)
);

-- 5. Öffentliche ACME-Accounts & DNS-01 Provider (inkl. CNAME-Delegations-Zonen)
CREATE TABLE IF NOT EXISTS dns_providers (
    id                          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name                        TEXT NOT NULL,
    provider_code               TEXT NOT NULL, -- cloudflare, azure, route53, hetzner, rfc2136, infoblox, powerdns, webhook
    challenge_alias_domain      TEXT,          -- Optional: isolierte CNAME-Delegationszone (z. B. acme-auth.firma.ch)
    credentials_sealed          JSONB NOT NULL,
    propagation_timeout_seconds INT NOT NULL DEFAULT 120,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS acme_accounts (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    directory_url       TEXT NOT NULL, -- Let's Encrypt, ZeroSSL, GTS, Sectigo/DigiCert/SwissSign EAB
    email               TEXT NOT NULL,
    eab_kid             TEXT,
    eab_hmac_sealed     JSONB,
    account_key_sealed  JSONB NOT NULL,
    account_url         TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. Verwaltete Zertifikate (Öffentlich per DNS-01 & Intern per eigener Sub-CA / ACME)
CREATE TABLE IF NOT EXISTS certificates (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name                    TEXT NOT NULL,
    source_type             TEXT NOT NULL CHECK (source_type IN ('public_acme', 'internal_ca', 'imported')),
    acme_account_id         UUID REFERENCES acme_accounts(id) ON DELETE SET NULL,
    dns_provider_id         UUID REFERENCES dns_providers(id) ON DELETE SET NULL,
    issuing_ca_id           UUID REFERENCES certificate_authorities(id) ON DELETE SET NULL,
    profile                 TEXT NOT NULL DEFAULT 'tls_server'
        CHECK (profile IN ('tls_server', 'tls_client', 'domain_controller', 'nps_radius', 'exchange_mail')),
    common_name             TEXT NOT NULL,
    san_dns                 TEXT[] NOT NULL DEFAULT '{}',
    san_ips                 TEXT[] NOT NULL DEFAULT '{}',
    key_algorithm           TEXT NOT NULL DEFAULT 'ECDSA-P256',
    renew_before_days       INT NOT NULL DEFAULT 30,
    serial_number           TEXT,
    thumbprint_sha256       TEXT,
    thumbprint_sha1         TEXT,
    cert_pem                TEXT,
    chain_pem               TEXT,
    private_key_sealed      JSONB,
    status                  TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'issued', 'expiring_soon', 'expired', 'revoked', 'error')),
    revoked_at              TIMESTAMPTZ,
    revocation_reason       INT,
    not_before              TIMESTAMPTZ,
    not_after               TIMESTAMPTZ,
    last_renewed_at         TIMESTAMPTZ,
    last_error              TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 7. Interne ACME EAB-Provisioner-Tokens (FQDN- & Quell-IP-gebunden)
CREATE TABLE IF NOT EXISTS acme_eab_tokens (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    issuing_ca_id           UUID NOT NULL REFERENCES certificate_authorities(id) ON DELETE CASCADE,
    description             TEXT NOT NULL,
    kid                     TEXT NOT NULL UNIQUE,
    hmac_secret_sealed      JSONB NOT NULL,
    allowed_domains         TEXT[] NOT NULL,         -- z. B. {'nas01.intern.lan', '*.app.intern.lan'}
    allowed_source_cidrs    TEXT[] NOT NULL DEFAULT '{}',
    allow_preauthorized     BOOLEAN NOT NULL DEFAULT TRUE, -- Kein Port 80 nötig wenn EAB gültig
    bound_account_thumbprint TEXT,
    expires_at              TIMESTAMPTZ,
    revoked                 BOOLEAN NOT NULL DEFAULT FALSE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 8. Sperrlisten-Publisher (SFTP/SCP, S3/Blob, SMB, Active Directory LDAP-CDP, Webhook)
CREATE TABLE IF NOT EXISTS crl_publishers (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    ca_id               UUID NOT NULL REFERENCES certificate_authorities(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    publisher_type      TEXT NOT NULL CHECK (publisher_type IN ('sftp_scp', 's3_blob', 'smb_share', 'ad_ldap_cdp', 'webhook_rest')),
    formats             TEXT[] NOT NULL DEFAULT '{der,pem}',
    config_json         JSONB NOT NULL,
    credentials_sealed  JSONB,
    relay_agent_id      UUID, -- Optional: Push über Kunden-Site-Relay ausführen
    last_published_at   TIMESTAMPTZ,
    last_status         TEXT,
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 9. Agenten (Windows/Linux Lokal-Installer & Site-Relay für Kundennetze ohne VPN)
CREATE TABLE IF NOT EXISTS agents (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    hostname            TEXT NOT NULL,
    os_arch             TEXT NOT NULL,
    version             TEXT NOT NULL,
    capabilities        TEXT[] NOT NULL DEFAULT '{}', -- site_relay, windows_dc, exchange, nps, rds, iis, linux_service
    is_site_relay       BOOLEAN NOT NULL DEFAULT FALSE,
    mtls_cert_thumbprint TEXT UNIQUE,
    enrollment_token_hash TEXT,
    status              TEXT NOT NULL DEFAULT 'pending',
    last_seen_at        TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 10. Zielsysteme (Targets) & Deployment-Aufträge
CREATE TABLE IF NOT EXISTS targets (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    connector_type      TEXT NOT NULL CHECK (connector_type IN (
        'fortigate', 'fortimail', 'fortipam', 'netscaler',
        'ssh_nginx', 'ssh_apache', 'winrm_jea', 'cloud_webhook',
        'agent_windows_dc', 'agent_exchange', 'agent_windows_nps',
        'agent_windows_rds', 'agent_windows_iis', 'agent_linux'
    )),
    execution_mode      TEXT NOT NULL DEFAULT 'direct' CHECK (execution_mode IN ('direct', 'agent_local', 'site_relay')),
    agent_id            UUID REFERENCES agents(id) ON DELETE SET NULL,
    config_json         JSONB NOT NULL,
    credentials_sealed  JSONB,
    assigned_cert_id    UUID REFERENCES certificates(id) ON DELETE SET NULL,
    last_deployed_at    TIMESTAMPTZ,
    last_deploy_status  TEXT,
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 11. Live-TLS-Endpunkt-Überwachung, Alarmkanäle & PSA-Incidents
CREATE TABLE IF NOT EXISTS monitored_endpoints (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    target_id               UUID REFERENCES targets(id) ON DELETE SET NULL,
    expected_cert_id        UUID REFERENCES certificates(id) ON DELETE SET NULL,
    relay_agent_id          UUID REFERENCES agents(id) ON DELETE SET NULL,
    name                    TEXT NOT NULL,
    host                    TEXT NOT NULL,
    port                    INT NOT NULL DEFAULT 443,
    protocol                TEXT NOT NULL DEFAULT 'https'
        CHECK (protocol IN ('https', 'ldaps', 'smtp_starttls', 'smtps', 'imap_starttls', 'imaps', 'rdp_tls')),
    sni                     TEXT,
    observed_thumbprint     TEXT,
    observed_not_after      TIMESTAMPTZ,
    days_remaining          INT,
    thumbprint_matches      BOOLEAN,
    chain_valid             BOOLEAN,
    last_checked_at         TIMESTAMPTZ,
    health_state            TEXT NOT NULL DEFAULT 'unknown'
        CHECK (health_state IN ('unknown', 'healthy', 'warning', 'critical', 'unreachable')),
    last_error              TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS incidents (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    dedup_key           TEXT NOT NULL,
    severity            TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    title               TEXT NOT NULL,
    details             TEXT NOT NULL,
    state               TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'acknowledged', 'resolved')),
    external_ticket_ref TEXT,
    opened_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at         TIMESTAMPTZ,
    UNIQUE (tenant_id, dedup_key)
);

-- 12. Unveränderliches Hash-verkettetes Audit-Log
CREATE TABLE IF NOT EXISTS audit_logs (
    seq             BIGSERIAL PRIMARY KEY,
    tenant_id       UUID REFERENCES tenants(id) ON DELETE SET NULL,
    occurred_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor           TEXT NOT NULL,
    source_ip       TEXT NOT NULL,
    action          TEXT NOT NULL,
    resource_type   TEXT NOT NULL,
    resource_id     TEXT NOT NULL,
    payload_json    JSONB NOT NULL DEFAULT '{}',
    prev_hash       TEXT NOT NULL,
    entry_hash      TEXT NOT NULL UNIQUE
);

-- =============================================================================
-- Strikte Mandanten-Isolation per PostgreSQL Row-Level Security (RLS)
-- =============================================================================
DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'identity_providers', 'certificate_authorities', 'dns_providers',
        'acme_accounts', 'certificates', 'acme_eab_tokens', 'crl_publishers',
        'agents', 'targets', 'monitored_endpoints', 'incidents', 'audit_logs'
    ]
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', tbl);
        EXECUTE format('DROP POLICY IF EXISTS rls_tenant_isolation ON %I;', tbl);
        EXECUTE format($pol$
            CREATE POLICY rls_tenant_isolation ON %I
            USING (
                current_setting('app.is_superadmin', true) = 'true'
                OR (
                    current_setting('app.current_tenant_id', true) <> ''
                    AND tenant_id = current_setting('app.current_tenant_id', true)::uuid
                )
            )
            WITH CHECK (
                current_setting('app.is_superadmin', true) = 'true'
                OR (
                    current_setting('app.current_tenant_id', true) <> ''
                    AND tenant_id = current_setting('app.current_tenant_id', true)::uuid
                )
            );
        $pol$, tbl);
    END LOOP;
END $$;
