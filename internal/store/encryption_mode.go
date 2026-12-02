package store

import (
	"fmt"

	"github.com/mawi-ch/AutoCert/internal/crypto"
)

// SetDatabaseEncryptionMode schaltet die PostgreSQL-Feldverschlüsselung live ein (AES-256-GCM, v=1)
// oder aus (Klartext, v=0) und migriert sämtliche vorhandenen Geheimnisse verlustfrei!
func (r *Repository) SetDatabaseEncryptionMode(scope AccessScope, enableEncryption bool) (int, error) {
	if !scope.IsSuperAdmin {
		return 0, ErrTenantAccessDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.vault.IsEncryptionEnabled() == enableEncryption {
		return 0, r.persistLocked()
	}

	// 1. Aktuelle Klartext-DEKs aller Mandanten vor dem Umschalten auslesen
	oldDEKs := make(map[string]*crypto.SealedBlob, len(r.state.Tenants))
	rawDEKs := make(map[string][]byte, len(r.state.Tenants))
	for id, t := range r.state.Tenants {
		oldDEKs[id] = t.WrappedDEK
		raw, err := r.vault.UnwrapTenantDEK(id, t.WrappedDEK)
		if err != nil {
			return 0, fmt.Errorf("mandant %s DEK konnte vor Migration nicht gelesen werden: %w", t.Slug, err)
		}
		rawDEKs[id] = raw
	}
	defer func() {
		for _, b := range rawDEKs {
			crypto.ZeroBytes(b)
		}
	}()

	// 2. Zielmodus im Vault aktivieren und alle Mandanten-DEKs neu einpacken (v=1 oder v=0)
	r.vault.SetEncryptionEnabled(enableEncryption)
	newDEKs := make(map[string]*crypto.SealedBlob, len(r.state.Tenants))
	migrated := 0

	for id, t := range r.state.Tenants {
		wrapped, err := r.vault.WrapTenantDEK(id, rawDEKs[id])
		if err != nil {
			return 0, err
		}
		t.WrappedDEK = wrapped
		newDEKs[id] = wrapped
		migrated++
	}

	// 3. Alle mandantenbezogenen Geheimnisse verlustfrei umhüllen
	for _, ca := range r.state.CAs {
		if ca.PrivateKeySealed != nil {
			objType := "subca_key"
			if ca.CAType == "root" {
				objType = "root_ca_key"
			}
			b, err := r.vault.RewrapTenantSecret(ca.TenantID, oldDEKs[ca.TenantID], newDEKs[ca.TenantID], objType, ca.ID, ca.PrivateKeySealed)
			if err != nil {
				return 0, err
			}
			ca.PrivateKeySealed = b
			migrated++
		}
	}
	for _, cert := range r.state.Certificates {
		if cert.PrivateKeySealed != nil {
			b, err := r.vault.RewrapTenantSecret(cert.TenantID, oldDEKs[cert.TenantID], newDEKs[cert.TenantID], "cert_key", cert.ID, cert.PrivateKeySealed)
			if err != nil {
				return 0, err
			}
			cert.PrivateKeySealed = b
			migrated++
		}
	}
	for _, dp := range r.state.DNSProviders {
		if dp.CredentialsSealed != nil {
			b, err := r.vault.RewrapTenantSecret(dp.TenantID, oldDEKs[dp.TenantID], newDEKs[dp.TenantID], "dns_creds", dp.ID, dp.CredentialsSealed)
			if err != nil {
				return 0, err
			}
			dp.CredentialsSealed = b
			migrated++
		}
	}
	for _, acc := range r.state.ACMEAccounts {
		if acc.AccountKeySealed != nil {
			b, err := r.vault.RewrapTenantSecret(acc.TenantID, oldDEKs[acc.TenantID], newDEKs[acc.TenantID], "acme_acc_key", acc.ID, acc.AccountKeySealed)
			if err != nil {
				return 0, err
			}
			acc.AccountKeySealed = b
			migrated++
		}
		if acc.EABHMACSealed != nil {
			b, err := r.vault.RewrapTenantSecret(acc.TenantID, oldDEKs[acc.TenantID], newDEKs[acc.TenantID], "acme_eab_hmac", acc.ID, acc.EABHMACSealed)
			if err != nil {
				return 0, err
			}
			acc.EABHMACSealed = b
			migrated++
		}
	}
	for _, tok := range r.state.EABTokens {
		if tok.HMACSecretSealed != nil {
			b, err := r.vault.RewrapTenantSecret(tok.TenantID, oldDEKs[tok.TenantID], newDEKs[tok.TenantID], "acme_eab", tok.ID, tok.HMACSecretSealed)
			if err != nil {
				return 0, err
			}
			tok.HMACSecretSealed = b
			migrated++
		}
	}
	for _, tg := range r.state.Targets {
		if tg.CredentialsSealed != nil {
			b, err := r.vault.RewrapTenantSecret(tg.TenantID, oldDEKs[tg.TenantID], newDEKs[tg.TenantID], "target_cred", tg.ID, tg.CredentialsSealed)
			if err != nil {
				return 0, err
			}
			tg.CredentialsSealed = b
			migrated++
		}
	}
	for _, pub := range r.state.Publishers {
		if pub.CredentialsSealed != nil {
			b, err := r.vault.RewrapTenantSecret(pub.TenantID, oldDEKs[pub.TenantID], newDEKs[pub.TenantID], "pub_cred", pub.ID, pub.CredentialsSealed)
			if err != nil {
				return 0, err
			}
			pub.CredentialsSealed = b
			migrated++
		}
	}

	return migrated, r.persistLocked()
}
