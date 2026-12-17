package store

import (
	"fmt"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/crypto"
)

// SetDatabaseEncryptionMode switches database field encryption on (AES-256-GCM, v=1)
// or off (plain text, v=0) live and migrates all existing secrets losslessly and atomically!
func (r *Repository) SetDatabaseEncryptionMode(scope AccessScope, enableEncryption bool) (int, error) {
	if !scope.IsSuperAdmin {
		return 0, ErrTenantAccessDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	prevMode := r.vault.IsEncryptionEnabled()
	if prevMode == enableEncryption {
		return 0, r.persistLocked()
	}

	// 1. Read the current plain-text DEKs (and global TOTP DEK) before switching
	oldDEKs := make(map[string]*crypto.SealedBlob, len(r.state.Tenants))
	rawDEKs := make(map[string][]byte, len(r.state.Tenants))
	for id, t := range r.state.Tenants {
		oldDEKs[id] = t.WrappedDEK
		raw, err := r.vault.UnwrapTenantDEK(id, t.WrappedDEK)
		if err != nil {
			return 0, fmt.Errorf("tenant %s DEK could not be read before migration: %w", t.Slug, err)
		}
		rawDEKs[id] = raw
	}
	defer func() {
		for _, b := range rawDEKs {
			crypto.ZeroBytes(b)
		}
	}()

	globalKey := r.vault.DeriveSubkey("autocert-global-secrets-dek-v1")
	defer crypto.ZeroBytes(globalKey)
	oldGlobalDEK, err := r.vault.WrapTenantDEK("global-users", globalKey)
	if err != nil {
		return 0, err
	}
	legacyGlobalKey1 := r.vault.DeriveSubkeyLegacy("autocert-global-secrets-dek-v1")
	defer crypto.ZeroBytes(legacyGlobalKey1)
	oldLegacyGlobalDEK1, err := r.vault.WrapTenantDEK("global-users", legacyGlobalKey1)
	if err != nil {
		return 0, err
	}
	legacyGlobalKey2 := r.vault.DeriveSubkeyLegacy("autocert-session-signing-key-v1")
	defer crypto.ZeroBytes(legacyGlobalKey2)
	oldLegacyGlobalDEK2, err := r.vault.WrapTenantDEK("global-users", legacyGlobalKey2)
	if err != nil {
		return 0, err
	}

	// 2. Activate the target mode in the vault and stage rewrapped DEKs + secrets
	r.vault.SetEncryptionEnabled(enableEncryption)
	rollbackVault := func() {
		r.vault.SetEncryptionEnabled(prevMode)
	}

	newDEKs := make(map[string]*crypto.SealedBlob, len(r.state.Tenants))
	migrated := 0

	for id := range r.state.Tenants {
		wrapped, err := r.vault.WrapTenantDEK(id, rawDEKs[id])
		if err != nil {
			rollbackVault()
			return 0, err
		}
		newDEKs[id] = wrapped
		migrated++
	}
	newGlobalDEK, err := r.vault.WrapTenantDEK("global-users", globalKey)
	if err != nil {
		rollbackVault()
		return 0, err
	}

	stagedCA := make(map[string]*crypto.SealedBlob)
	stagedCAOCSP := make(map[string]*crypto.SealedBlob)
	stagedCert := make(map[string]*crypto.SealedBlob)
	stagedDNS := make(map[string]*crypto.SealedBlob)
	stagedACMEKey := make(map[string]*crypto.SealedBlob)
	stagedACMEEAB := make(map[string]*crypto.SealedBlob)
	stagedEAB := make(map[string]*crypto.SealedBlob)
	stagedTarget := make(map[string]*crypto.SealedBlob)
	stagedPub := make(map[string]*crypto.SealedBlob)
	stagedUserTOTP := make(map[string]*crypto.SealedBlob)
	stagedAgentJob := make(map[string]*crypto.SealedBlob)
	stagedAlertHMAC := make(map[string]*crypto.SealedBlob)
	stagedAlertM365 := make(map[string]*crypto.SealedBlob)
	stagedAlertTeams := make(map[string]*crypto.SealedBlob)
	stagedAlertTicket := make(map[string]*crypto.SealedBlob)
	var stagedSSOEntra *crypto.SealedBlob

	// 3. Rewrap all secrets into staging maps without mutating live state yet
	for id, ca := range r.state.CAs {
		if ca.PrivateKeySealed != nil {
			objType := "subca_key"
			if ca.CAType == "root" {
				objType = "root_ca_key"
			}
			b, err := r.vault.RewrapTenantSecret(ca.TenantID, oldDEKs[ca.TenantID], newDEKs[ca.TenantID], objType, ca.ID, ca.PrivateKeySealed)
			if err != nil {
				rollbackVault()
				return 0, err
			}
			stagedCA[id] = b
			migrated++
		}
		if ca.OCSPResponderKeySealed != nil {
			b, err := r.vault.RewrapTenantSecret(ca.TenantID, oldDEKs[ca.TenantID], newDEKs[ca.TenantID], "ocsp_responder_key", ca.ID, ca.OCSPResponderKeySealed)
			if err != nil {
				rollbackVault()
				return 0, err
			}
			stagedCAOCSP[id] = b
			migrated++
		}
	}
	for id, cert := range r.state.Certificates {
		if cert.PrivateKeySealed != nil {
			b, err := r.vault.RewrapTenantSecret(cert.TenantID, oldDEKs[cert.TenantID], newDEKs[cert.TenantID], "cert_key", cert.ID, cert.PrivateKeySealed)
			if err != nil {
				rollbackVault()
				return 0, err
			}
			stagedCert[id] = b
			migrated++
		}
	}
	for id, dp := range r.state.DNSProviders {
		if dp.CredentialsSealed != nil {
			b, err := r.vault.RewrapTenantSecret(dp.TenantID, oldDEKs[dp.TenantID], newDEKs[dp.TenantID], "dns_creds", dp.ID, dp.CredentialsSealed)
			if err != nil {
				rollbackVault()
				return 0, err
			}
			stagedDNS[id] = b
			migrated++
		}
	}
	for id, acc := range r.state.ACMEAccounts {
		if acc.AccountKeySealed != nil {
			b, err := r.vault.RewrapTenantSecret(acc.TenantID, oldDEKs[acc.TenantID], newDEKs[acc.TenantID], "acme_acc_key", acc.ID, acc.AccountKeySealed)
			if err != nil {
				rollbackVault()
				return 0, err
			}
			stagedACMEKey[id] = b
			migrated++
		}
		if acc.EABHMACSealed != nil {
			b, err := r.vault.RewrapTenantSecret(acc.TenantID, oldDEKs[acc.TenantID], newDEKs[acc.TenantID], "acme_eab_hmac", acc.ID, acc.EABHMACSealed)
			if err != nil {
				rollbackVault()
				return 0, err
			}
			stagedACMEEAB[id] = b
			migrated++
		}
	}
	for id, tok := range r.state.EABTokens {
		if tok.HMACSecretSealed != nil {
			b, err := r.vault.RewrapTenantSecret(tok.TenantID, oldDEKs[tok.TenantID], newDEKs[tok.TenantID], "acme_eab", tok.ID, tok.HMACSecretSealed)
			if err != nil {
				rollbackVault()
				return 0, err
			}
			stagedEAB[id] = b
			migrated++
		}
	}
	for id, tg := range r.state.Targets {
		if tg.CredentialsSealed != nil {
			b, err := r.vault.RewrapTenantSecret(tg.TenantID, oldDEKs[tg.TenantID], newDEKs[tg.TenantID], "target_cred", tg.ID, tg.CredentialsSealed)
			if err != nil {
				rollbackVault()
				return 0, err
			}
			stagedTarget[id] = b
			migrated++
		}
	}
	for id, pub := range r.state.Publishers {
		if pub.CredentialsSealed != nil {
			b, err := r.vault.RewrapTenantSecret(pub.TenantID, oldDEKs[pub.TenantID], newDEKs[pub.TenantID], "pub_cred", pub.ID, pub.CredentialsSealed)
			if err != nil {
				rollbackVault()
				return 0, err
			}
			stagedPub[id] = b
			migrated++
		}
	}
	for id, u := range r.state.Users {
		if u.TOTPSecretSealed != nil {
			var (
				b   *crypto.SealedBlob
				err error
			)
			if u.TenantID == "" {
				b, err = r.vault.RewrapTenantSecret("global-users", oldGlobalDEK, newGlobalDEK, "user_totp", u.ID, u.TOTPSecretSealed)
				if err != nil {
					b, err = r.vault.RewrapTenantSecret("global-users", oldLegacyGlobalDEK1, newGlobalDEK, "user_totp", u.ID, u.TOTPSecretSealed)
				}
				if err != nil {
					b, err = r.vault.RewrapTenantSecret("global-users", oldLegacyGlobalDEK2, newGlobalDEK, "user_totp", u.ID, u.TOTPSecretSealed)
				}
			} else {
				b, err = r.vault.RewrapTenantSecret(u.TenantID, oldDEKs[u.TenantID], newDEKs[u.TenantID], "user_totp", u.ID, u.TOTPSecretSealed)
			}
			if err != nil {
				rollbackVault()
				return 0, err
			}
			stagedUserTOTP[id] = b
			migrated++
		}
	}
	for id, job := range r.state.AgentJobs {
		if job.PayloadSealed != nil {
			b, err := r.vault.RewrapTenantSecret(job.TenantID, oldDEKs[job.TenantID], newDEKs[job.TenantID], "agent_job", job.ID, job.PayloadSealed)
			if err != nil {
				rollbackVault()
				return 0, err
			}
			stagedAgentJob[id] = b
			migrated++
		}
	}
	for tid, cfg := range r.state.AlertConfigs {
		if cfg.TeamsWebhookSealed != nil {
			b, err := r.vault.RewrapTenantSecret(tid, oldDEKs[tid], newDEKs[tid], "alert_teams_url", tid, cfg.TeamsWebhookSealed)
			if err != nil {
				rollbackVault()
				return 0, err
			}
			stagedAlertTeams[tid] = b
			migrated++
		}
		if cfg.TicketHookSealed != nil {
			b, err := r.vault.RewrapTenantSecret(tid, oldDEKs[tid], newDEKs[tid], "alert_ticket_url", tid, cfg.TicketHookSealed)
			if err != nil {
				rollbackVault()
				return 0, err
			}
			stagedAlertTicket[tid] = b
			migrated++
		}
		if cfg.TicketHMACKeySealed != nil {
			b, err := r.vault.RewrapTenantSecret(tid, oldDEKs[tid], newDEKs[tid], "alert_hmac", tid, cfg.TicketHMACKeySealed)
			if err != nil {
				rollbackVault()
				return 0, err
			}
			stagedAlertHMAC[tid] = b
			migrated++
		}
		if cfg.M365ClientSecretSealed != nil {
			b, err := r.vault.RewrapTenantSecret(tid, oldDEKs[tid], newDEKs[tid], "alert_m365", tid, cfg.M365ClientSecretSealed)
			if err != nil {
				rollbackVault()
				return 0, err
			}
			stagedAlertM365[tid] = b
			migrated++
		}
	}
	if r.state.SSOConfig != nil && r.state.SSOConfig.EntraClientSecretSealed != nil {
		b, err := r.vault.RewrapTenantSecret("global-users", oldGlobalDEK, newGlobalDEK, "sso_entra_secret", "global", r.state.SSOConfig.EntraClientSecretSealed)
		if err != nil {
			b, err = r.vault.RewrapTenantSecret("global-users", oldLegacyGlobalDEK1, newGlobalDEK, "sso_entra_secret", "global", r.state.SSOConfig.EntraClientSecretSealed)
		}
		if err != nil {
			b, err = r.vault.RewrapTenantSecret("global-users", oldLegacyGlobalDEK2, newGlobalDEK, "sso_entra_secret", "global", r.state.SSOConfig.EntraClientSecretSealed)
		}
		if err != nil {
			rollbackVault()
			return 0, err
		}
		stagedSSOEntra = b
		migrated++
	}

	// 4. Snapshot previous blobs in case persistLocked fails, then apply staged blobs
	prevCA := make(map[string]*crypto.SealedBlob, len(stagedCA))
	prevCAOCSP := make(map[string]*crypto.SealedBlob, len(stagedCAOCSP))
	prevCert := make(map[string]*crypto.SealedBlob, len(stagedCert))
	prevDNS := make(map[string]*crypto.SealedBlob, len(stagedDNS))
	prevACMEKey := make(map[string]*crypto.SealedBlob, len(stagedACMEKey))
	prevACMEEAB := make(map[string]*crypto.SealedBlob, len(stagedACMEEAB))
	prevEAB := make(map[string]*crypto.SealedBlob, len(stagedEAB))
	prevTarget := make(map[string]*crypto.SealedBlob, len(stagedTarget))
	prevPub := make(map[string]*crypto.SealedBlob, len(stagedPub))
	prevUserTOTP := make(map[string]*crypto.SealedBlob, len(stagedUserTOTP))
	prevAgentJob := make(map[string]*crypto.SealedBlob, len(stagedAgentJob))
	prevAlertHMAC := make(map[string]*crypto.SealedBlob, len(stagedAlertHMAC))
	prevAlertM365 := make(map[string]*crypto.SealedBlob, len(stagedAlertM365))
	prevAlertTeams := make(map[string]*crypto.SealedBlob, len(stagedAlertTeams))
	prevAlertTicket := make(map[string]*crypto.SealedBlob, len(stagedAlertTicket))
	var prevSSOEntra *crypto.SealedBlob

	for id, b := range newDEKs {
		r.state.Tenants[id].WrappedDEK = b
	}
	for id, b := range stagedCA {
		prevCA[id] = r.state.CAs[id].PrivateKeySealed
		r.state.CAs[id].PrivateKeySealed = b
	}
	for id, b := range stagedCAOCSP {
		prevCAOCSP[id] = r.state.CAs[id].OCSPResponderKeySealed
		r.state.CAs[id].OCSPResponderKeySealed = b
	}
	for id, b := range stagedCert {
		prevCert[id] = r.state.Certificates[id].PrivateKeySealed
		r.state.Certificates[id].PrivateKeySealed = b
	}
	for id, b := range stagedDNS {
		prevDNS[id] = r.state.DNSProviders[id].CredentialsSealed
		r.state.DNSProviders[id].CredentialsSealed = b
	}
	for id, b := range stagedACMEKey {
		prevACMEKey[id] = r.state.ACMEAccounts[id].AccountKeySealed
		r.state.ACMEAccounts[id].AccountKeySealed = b
	}
	for id, b := range stagedACMEEAB {
		prevACMEEAB[id] = r.state.ACMEAccounts[id].EABHMACSealed
		r.state.ACMEAccounts[id].EABHMACSealed = b
	}
	for id, b := range stagedEAB {
		prevEAB[id] = r.state.EABTokens[id].HMACSecretSealed
		r.state.EABTokens[id].HMACSecretSealed = b
	}
	for id, b := range stagedTarget {
		prevTarget[id] = r.state.Targets[id].CredentialsSealed
		r.state.Targets[id].CredentialsSealed = b
	}
	for id, b := range stagedPub {
		prevPub[id] = r.state.Publishers[id].CredentialsSealed
		r.state.Publishers[id].CredentialsSealed = b
	}
	for id, b := range stagedUserTOTP {
		prevUserTOTP[id] = r.state.Users[id].TOTPSecretSealed
		r.state.Users[id].TOTPSecretSealed = b
	}
	for id, b := range stagedAgentJob {
		prevAgentJob[id] = r.state.AgentJobs[id].PayloadSealed
		r.state.AgentJobs[id].PayloadSealed = b
	}
	for tid, b := range stagedAlertHMAC {
		prevAlertHMAC[tid] = r.state.AlertConfigs[tid].TicketHMACKeySealed
		r.state.AlertConfigs[tid].TicketHMACKeySealed = b
	}
	for tid, b := range stagedAlertM365 {
		prevAlertM365[tid] = r.state.AlertConfigs[tid].M365ClientSecretSealed
		r.state.AlertConfigs[tid].M365ClientSecretSealed = b
	}
	for tid, b := range stagedAlertTeams {
		prevAlertTeams[tid] = r.state.AlertConfigs[tid].TeamsWebhookSealed
		r.state.AlertConfigs[tid].TeamsWebhookSealed = b
	}
	for tid, b := range stagedAlertTicket {
		prevAlertTicket[tid] = r.state.AlertConfigs[tid].TicketHookSealed
		r.state.AlertConfigs[tid].TicketHookSealed = b
	}
	if stagedSSOEntra != nil {
		prevSSOEntra = r.state.SSOConfig.EntraClientSecretSealed
		r.state.SSOConfig.EntraClientSecretSealed = stagedSSOEntra
	}

	if err := r.persistLocked(); err != nil {
		rollbackVault()
		for id, b := range oldDEKs {
			r.state.Tenants[id].WrappedDEK = b
		}
		for id, b := range prevCA {
			r.state.CAs[id].PrivateKeySealed = b
		}
		for id, b := range prevCAOCSP {
			r.state.CAs[id].OCSPResponderKeySealed = b
		}
		for id, b := range prevCert {
			r.state.Certificates[id].PrivateKeySealed = b
		}
		for id, b := range prevDNS {
			r.state.DNSProviders[id].CredentialsSealed = b
		}
		for id, b := range prevACMEKey {
			r.state.ACMEAccounts[id].AccountKeySealed = b
		}
		for id, b := range prevACMEEAB {
			r.state.ACMEAccounts[id].EABHMACSealed = b
		}
		for id, b := range prevEAB {
			r.state.EABTokens[id].HMACSecretSealed = b
		}
		for id, b := range prevTarget {
			r.state.Targets[id].CredentialsSealed = b
		}
		for id, b := range prevPub {
			r.state.Publishers[id].CredentialsSealed = b
		}
		for id, b := range prevUserTOTP {
			r.state.Users[id].TOTPSecretSealed = b
		}
		for id, b := range prevAgentJob {
			r.state.AgentJobs[id].PayloadSealed = b
		}
		for tid, b := range prevAlertHMAC {
			r.state.AlertConfigs[tid].TicketHMACKeySealed = b
		}
		for tid, b := range prevAlertM365 {
			r.state.AlertConfigs[tid].M365ClientSecretSealed = b
		}
		for tid, b := range prevAlertTeams {
			r.state.AlertConfigs[tid].TeamsWebhookSealed = b
		}
		for tid, b := range prevAlertTicket {
			r.state.AlertConfigs[tid].TicketHookSealed = b
		}
		if stagedSSOEntra != nil {
			r.state.SSOConfig.EntraClientSecretSealed = prevSSOEntra
		}
		return 0, err
	}

	return migrated, nil
}

// RotateMasterKEK atomically re-wraps all tenant DEKs, global secrets, and audit HMACs under newMasterKEK.
// Tenant secrets sealed with each tenant's DEK stay untouched because the underlying DEK bytes do not change.
func (r *Repository) RotateMasterKEK(scope AccessScope, newMasterKEK []byte, auditLog *audit.Logger) (int, error) {
	if !scope.IsSuperAdmin {
		return 0, ErrTenantAccessDenied
	}
	newVault, err := r.vault.CloneWithMasterKEK(newMasterKEK)
	if err != nil {
		return 0, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	oldVault := r.vault
	oldDEKs := make(map[string]*crypto.SealedBlob, len(r.state.Tenants))
	newDEKs := make(map[string]*crypto.SealedBlob, len(r.state.Tenants))
	rotated := 0

	for id, t := range r.state.Tenants {
		oldDEKs[id] = t.WrappedDEK
		rawDEK, err := oldVault.UnwrapTenantDEK(id, t.WrappedDEK)
		if err != nil {
			return 0, fmt.Errorf("tenant %s DEK could not be unwrapped: %w", t.Slug, err)
		}
		wrapped, wErr := newVault.WrapTenantDEK(id, rawDEK)
		crypto.ZeroBytes(rawDEK)
		if wErr != nil {
			return 0, wErr
		}
		newDEKs[id] = wrapped
		rotated++
	}

	// Build candidate old global DEKs (HKDF + pre-HKDF HMAC + legacy session-key fallback)
	var oldGlobalDEKs []*crypto.SealedBlob
	for _, k := range [][]byte{
		oldVault.DeriveSubkey("autocert-global-secrets-dek-v1"),
		oldVault.DeriveSubkeyLegacy("autocert-global-secrets-dek-v1"),
		oldVault.DeriveSubkeyLegacy("autocert-session-signing-key-v1"),
	} {
		if dek, wErr := oldVault.WrapTenantDEK("global-users", k); wErr == nil {
			oldGlobalDEKs = append(oldGlobalDEKs, dek)
		}
		crypto.ZeroBytes(k)
	}
	newGlobalKey := newVault.DeriveSubkey("autocert-global-secrets-dek-v1")
	defer crypto.ZeroBytes(newGlobalKey)
	newGlobalDEK, err := newVault.WrapTenantDEK("global-users", newGlobalKey)
	if err != nil {
		return 0, err
	}

	rewrapGlobal := func(objType, objID string, blob *crypto.SealedBlob) (*crypto.SealedBlob, error) {
		var plain []byte
		var lastErr error
		for _, gDEK := range oldGlobalDEKs {
			p, oErr := oldVault.OpenTenantSecret("global-users", gDEK, objType, objID, blob)
			if oErr == nil {
				plain = p
				break
			}
			lastErr = oErr
		}
		if plain == nil {
			return nil, fmt.Errorf("global secret %s/%s could not be decrypted: %w", objType, objID, lastErr)
		}
		defer crypto.ZeroBytes(plain)
		return newVault.SealTenantSecret("global-users", newGlobalDEK, objType, objID, plain)
	}

	stagedUserTOTP := make(map[string]*crypto.SealedBlob)
	for id, u := range r.state.Users {
		if u.TenantID == "" && u.TOTPSecretSealed != nil {
			b, err := rewrapGlobal("user_totp", u.ID, u.TOTPSecretSealed)
			if err != nil {
				return 0, err
			}
			stagedUserTOTP[id] = b
			rotated++
		}
	}
	var stagedSSOEntra *crypto.SealedBlob
	if r.state.SSOConfig != nil && r.state.SSOConfig.EntraClientSecretSealed != nil {
		b, err := rewrapGlobal("sso_entra_secret", "global", r.state.SSOConfig.EntraClientSecretSealed)
		if err != nil {
			return 0, err
		}
		stagedSSOEntra = b
		rotated++
	}

	// Rekey audit chain if an audit logger is attached
	var oldAuditMAC []byte
	var prevAuditEntries []audit.Entry
	var prevAuditCheckpoint *audit.Checkpoint
	if auditLog != nil {
		oldAuditMAC = auditLog.MACKey()
		prevAuditEntries = auditLog.All()
		prevAuditCheckpoint = auditLog.Checkpoint()
		newAuditMAC := audit.DeriveAuditMACKey(newMasterKEK)
		defer crypto.ZeroBytes(newAuditMAC)
		if err := auditLog.RekeyMAC(oldAuditMAC, newAuditMAC); err != nil {
			return 0, fmt.Errorf("audit chain rekey failed: %w", err)
		}
		r.auditRewrite = true // every stored entry has a new MAC
	}

	// Apply staged changes with full rollback if persistLocked fails
	prevTOTP := make(map[string]*crypto.SealedBlob, len(stagedUserTOTP))
	var prevSSO *crypto.SealedBlob
	for id, b := range newDEKs {
		r.state.Tenants[id].WrappedDEK = b
	}
	for id, b := range stagedUserTOTP {
		prevTOTP[id] = r.state.Users[id].TOTPSecretSealed
		r.state.Users[id].TOTPSecretSealed = b
	}
	if stagedSSOEntra != nil {
		prevSSO = r.state.SSOConfig.EntraClientSecretSealed
		r.state.SSOConfig.EntraClientSecretSealed = stagedSSOEntra
	}
	r.vault = newVault
	if auditLog != nil {
		actor := scope.Actor
		if actor == "" {
			actor = "cli"
		}
		auditLog.Record("", actor, "127.0.0.1", "system.master_kek_rotated", "system", "master_kek", map[string]int{"rotated": rotated})
	}

	if err := r.persistLocked(); err != nil {
		r.vault = oldVault
		for id, b := range oldDEKs {
			r.state.Tenants[id].WrappedDEK = b
		}
		for id, b := range prevTOTP {
			r.state.Users[id].TOTPSecretSealed = b
		}
		if stagedSSOEntra != nil {
			r.state.SSOConfig.EntraClientSecretSealed = prevSSO
		}
		if auditLog != nil {
			auditLog.SetMACKey(oldAuditMAC)
			_ = auditLog.Restore(prevAuditCheckpoint, prevAuditEntries)
		}
		return 0, err
	}
	return rotated, nil
}
