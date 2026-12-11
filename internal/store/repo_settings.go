package store

import (
	"time"

	"github.com/mawi-ch/AutoCert/internal/crypto"
)

func (r *Repository) globalSettingsDEK() (*crypto.SealedBlob, error) {
	key := r.vault.DeriveSubkey("autocert-global-secrets-dek-v1")
	defer crypto.ZeroBytes(key)
	return r.vault.WrapTenantDEK("global-users", key)
}

func (r *Repository) legacyGlobalSettingsDEKs() []*crypto.SealedBlob {
	var out []*crypto.SealedBlob
	for _, k := range [][]byte{
		r.vault.DeriveSubkeyLegacy("autocert-global-secrets-dek-v1"),
		r.vault.DeriveSubkeyLegacy("autocert-session-signing-key-v1"),
	} {
		if dek, err := r.vault.WrapTenantDEK("global-users", k); err == nil {
			out = append(out, dek)
		}
		crypto.ZeroBytes(k)
	}
	return out
}

func (r *Repository) GetSSOConfig() *SSOProviderConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.state.SSOConfig == nil {
		return &SSOProviderConfig{ADDefaultRole: "TenantAuditor", EntraDefaultRole: "TenantAuditor"}
	}
	cp := *r.state.SSOConfig
	if r.vault != nil && cp.EntraClientSecretSealed != nil {
		if gDEK, err := r.globalSettingsDEK(); err == nil {
			if plain, oErr := r.vault.OpenTenantSecret("global-users", gDEK, "sso_entra_secret", "global", cp.EntraClientSecretSealed); oErr == nil {
				cp.EntraClientSecret = string(plain)
			} else {
				for _, lDEK := range r.legacyGlobalSettingsDEKs() {
					if plain, oErr := r.vault.OpenTenantSecret("global-users", lDEK, "sso_entra_secret", "global", cp.EntraClientSecretSealed); oErr == nil {
						cp.EntraClientSecret = string(plain)
						break
					}
				}
			}
		}
	}
	cp.EntraClientSecretSealed = nil
	return &cp
}

func (r *Repository) SaveSSOConfig(scope AccessScope, cfg *SSOProviderConfig) error {
	if !scope.IsSuperAdmin {
		return ErrTenantAccessDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cfg.UpdatedAt = time.Now().UTC()
	cp := *cfg
	if r.vault != nil {
		if cp.EntraClientSecret != "" {
			gDEK, err := r.globalSettingsDEK()
			if err != nil {
				return err
			}
			blob, err := r.vault.SealTenantSecret("global-users", gDEK, "sso_entra_secret", "global", []byte(cp.EntraClientSecret))
			if err != nil {
				return err
			}
			cp.EntraClientSecretSealed = blob
			cp.EntraClientSecret = ""
		} else {
			cp.EntraClientSecretSealed = nil
		}
	}
	r.state.SSOConfig = &cp
	return r.persistLocked()
}

func (r *Repository) IsWinCAEnabled() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.state.SystemSettings != nil {
		return r.state.SystemSettings.WinCAEnabled
	}
	return r.state.WinCAEnabled
}

func (r *Repository) IsPublicACMEEnabled() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.state.SystemSettings != nil {
		return r.state.SystemSettings.PublicACMEEnabled
	}
	return true
}

func (r *Repository) IsInternalPKIEnabled() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.state.SystemSettings != nil {
		return r.state.SystemSettings.InternalPKIEnabled
	}
	return true
}

func (r *Repository) SetWinCAEnabled(scope AccessScope, enabled bool) error {
	if !scope.IsSuperAdmin {
		return ErrTenantAccessDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state.WinCAEnabled = enabled
	if r.state.SystemSettings != nil {
		r.state.SystemSettings.WinCAEnabled = enabled
		r.state.SystemSettings.UpdatedAt = time.Now().UTC()
	}
	return r.persistLocked()
}

func (r *Repository) GetSystemSettings(defaults SystemRuntimeSettings) SystemRuntimeSettings {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.state.SystemSettings == nil {
		defaults.WinCAEnabled = r.state.WinCAEnabled
		return defaults
	}
	out := *r.state.SystemSettings
	if out.AdminListenAddr == "" {
		out.AdminListenAddr = defaults.AdminListenAddr
	}
	if out.EnrollListenAddr == "" {
		out.EnrollListenAddr = defaults.EnrollListenAddr
	}
	if out.CRLListenAddr == "" {
		out.CRLListenAddr = defaults.CRLListenAddr
	}
	if out.WinCAListenAddr == "" {
		out.WinCAListenAddr = defaults.WinCAListenAddr
	}
	if out.AgentListenAddr == "" {
		out.AgentListenAddr = defaults.AgentListenAddr
	}
	if out.AdminIPAllowlistCSV == "" {
		out.AdminIPAllowlistCSV = defaults.AdminIPAllowlistCSV
	}
	if out.ACMEIPAllowlistCSV == "" {
		out.ACMEIPAllowlistCSV = defaults.ACMEIPAllowlistCSV
	}
	if out.WinCAIPAllowlistCSV == "" {
		out.WinCAIPAllowlistCSV = defaults.WinCAIPAllowlistCSV
	}
	if out.AgentIPAllowlistCSV == "" {
		out.AgentIPAllowlistCSV = defaults.AgentIPAllowlistCSV
	}
	if out.BaseDomain == "" {
		out.BaseDomain = defaults.BaseDomain
	}
	if out.PublicCRLBaseURL == "" {
		out.PublicCRLBaseURL = defaults.PublicCRLBaseURL
	}
	return out
}

func (r *Repository) UpdateSystemSettings(scope AccessScope, s SystemRuntimeSettings) error {
	if !scope.IsSuperAdmin {
		return ErrTenantAccessDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s.UpdatedAt = time.Now().UTC()
	cp := s
	r.state.SystemSettings = &cp
	r.state.WinCAEnabled = s.WinCAEnabled
	return r.persistLocked()
}

func (r *Repository) GetADEnrollmentConfig() *ADEnrollmentConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.state.ADEnrollCfg == nil {
		return &ADEnrollmentConfig{
			AllowComputerTemplate: true,
			AllowUserTemplate:     true,
			AllowDCTemplate:       false,
			EmbedSIDExtension:     true,
			ValidityDays:          365,
			ProvisionerUser:       "autocert-gpo",
		}
	}
	cp := *r.state.ADEnrollCfg
	return &cp
}

func (r *Repository) SaveADEnrollmentConfig(scope AccessScope, cfg *ADEnrollmentConfig) error {
	if !scope.IsSuperAdmin {
		return ErrTenantAccessDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if cfg.ValidityDays <= 0 {
		cfg.ValidityDays = 365
	} else if cfg.ValidityDays > 730 {
		cfg.ValidityDays = 730
	}
	cfg.UpdatedAt = time.Now().UTC()
	cp := *cfg
	r.state.ADEnrollCfg = &cp
	return r.persistLocked()
}
