package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

var provisionerUserRe = regexp.MustCompile(`^[A-Za-z0-9._@\\\-]{1,128}$`)

func psSingleQuote(s string) string {
	s = strings.NewReplacer("\r", "", "\n", "").Replace(s)
	return strings.ReplaceAll(s, "'", "''")
}

func (p *Platform) handleGetModules(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims) {
	writeJSON(w, http.StatusOK, map[string]any{
		"win_ca_enabled":     p.Repo.IsWinCAEnabled(),
		"win_ca_listen_addr": p.Cfg.WinCAListenAddr,
	})
}

func (p *Platform) handleToggleModules(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if claims.GlobalRole != "GlobalSuperAdmin" {
		p.fail(w, r, http.StatusForbidden, "msg.api.modules_superadmin_only")
		return
	}
	var req struct {
		WinCAEnabled bool `json:"win_ca_enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	scope := store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}
	if err := p.Repo.SetWinCAEnabled(scope, req.WinCAEnabled); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Audit.Record("", claims.Username, r.RemoteAddr, "system.module_toggled", "module", "win_ca", map[string]bool{
		"win_ca_enabled": req.WinCAEnabled,
	})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]any{
		"win_ca_enabled":     p.Repo.IsWinCAEnabled(),
		"win_ca_listen_addr": p.Cfg.WinCAListenAddr,
	})
}

func (p *Platform) handleGetADEnrollmentConfig(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	cfg := p.Repo.GetADEnrollmentConfig()
	if claims.GlobalRole != "GlobalSuperAdmin" && (claims.TenantRole != "TenantAdmin" || cfg.TenantID == "" || claims.TenantID != cfg.TenantID) {
		p.fail(w, r, http.StatusForbidden, "msg.api.ad_enroll_forbidden")
		return
	}
	winCAURL := fmt.Sprintf("https://%s%s", p.Cfg.BaseDomain, p.Cfg.WinCAListenAddr)
	writeJSON(w, http.StatusOK, map[string]any{
		"win_ca_enabled":          p.Repo.IsWinCAEnabled(),
		"win_ca_listen_addr":      p.Cfg.WinCAListenAddr,
		"cep_url":                 winCAURL + "/ADPolicyProvider_CEP_UsernamePassword/service.svc/CEP",
		"ces_url":                 winCAURL + "/ADPolicyProvider_CES_UsernamePassword/service.svc/CES",
		"gpo_enroll_url":          winCAURL + "/ad-enroll/v1/gpo-enroll",
		"tenant_id":               cfg.TenantID,
		"issuing_ca_id":           cfg.IssuingCAID,
		"allow_computer_template": cfg.AllowComputerTemplate,
		"allow_user_template":     cfg.AllowUserTemplate,
		"allow_dc_template":       cfg.AllowDCTemplate,
		"embed_sid_extension":     cfg.EmbedSIDExtension,
		"validity_days":           cfg.ValidityDays,
		"provisioner_user":        cfg.ProvisionerUser,
		"has_provisioner_pass":    cfg.ProvisionerPassHash != "",
	})
}

func (p *Platform) handleSaveADEnrollmentConfig(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	if claims.GlobalRole != "GlobalSuperAdmin" {
		p.fail(w, r, http.StatusForbidden, "msg.api.ad_enroll_config_superadmin_only")
		return
	}
	var req struct {
		IssuingCAID           string `json:"issuing_ca_id"`
		AllowComputerTemplate bool   `json:"allow_computer_template"`
		AllowUserTemplate     bool   `json:"allow_user_template"`
		AllowDCTemplate       bool   `json:"allow_dc_template"`
		EmbedSIDExtension     bool   `json:"embed_sid_extension"`
		ValidityDays          int    `json:"validity_days"`
		ProvisionerUser       string `json:"provisioner_user"`
		ProvisionerPassword   string `json:"provisioner_password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	existing := p.Repo.GetADEnrollmentConfig()
	passHash := existing.ProvisionerPassHash
	if strings.TrimSpace(req.ProvisionerPassword) != "" {
		h, err := acrypto.HashPassword(req.ProvisionerPassword)
		if err != nil {
			p.failErr(w, r, http.StatusInternalServerError, err)
			return
		}
		passHash = h
	}
	tenantID := scope.TenantID
	if req.IssuingCAID != "" {
		ca, err := p.Repo.GetCA(store.AccessScope{IsSuperAdmin: true}, req.IssuingCAID)
		if err != nil {
			p.fail(w, r, http.StatusBadRequest, "msg.api.subca_not_found", err)
			return
		}
		tenantID = ca.TenantID
	}

	provUser := strings.TrimSpace(req.ProvisionerUser)
	if provUser != "" && !provisionerUserRe.MatchString(provUser) {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_request")
		return
	}

	cfg := &store.ADEnrollmentConfig{
		TenantID:              tenantID,
		IssuingCAID:           req.IssuingCAID,
		AllowComputerTemplate: req.AllowComputerTemplate,
		AllowUserTemplate:     req.AllowUserTemplate,
		AllowDCTemplate:       req.AllowDCTemplate,
		EmbedSIDExtension:     req.EmbedSIDExtension,
		ValidityDays:          req.ValidityDays,
		ProvisionerUser:       provUser,
		ProvisionerPassHash:   passHash,
	}
	if err := p.Repo.SaveADEnrollmentConfig(store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}, cfg); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(tenantID, claims.Username, r.RemoteAddr, "ad.enrollment_configured", "ad_config", req.IssuingCAID, map[string]bool{
		"computer": req.AllowComputerTemplate,
		"user":     req.AllowUserTemplate,
		"dc":       req.AllowDCTemplate,
	})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
}

func (p *Platform) handleDownloadGPOScript(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	cfg := p.Repo.GetADEnrollmentConfig()
	if claims.GlobalRole != "GlobalSuperAdmin" && (claims.TenantRole != "TenantAdmin" || cfg.TenantID == "" || claims.TenantID != cfg.TenantID) {
		p.fail(w, r, http.StatusForbidden, "msg.api.forbidden")
		return
	}
	if cfg.IssuingCAID == "" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.ad_subca_required")
		return
	}
	ca, err := p.Repo.GetCA(store.AccessScope{IsSuperAdmin: true}, cfg.IssuingCAID)
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}

	winCAURL := fmt.Sprintf("https://%s%s", p.Cfg.BaseDomain, p.Cfg.WinCAListenAddr)
	cepURL := winCAURL + "/ADPolicyProvider_CEP_UsernamePassword/service.svc/CEP"
	gpoEnrollURL := winCAURL + "/ad-enroll/v1/gpo-enroll"

	script := fmt.Sprintf(`<#
.SYNOPSIS
  AutoCert Active Directory GPO Auto-Enrollment Deployment (v0.8.0-alpha)
  Replaces a classic Microsoft Windows CA for computer, user & DC certificates.
#>
[CmdletBinding()]
param(
  [string]$ProvisionerUser = '%s',
  [Parameter(Mandatory=$true)][string]$ProvisionerPassword,
  [string]$GPOName = "AutoCert-PKI-AutoEnrollment"
)

$ErrorActionPreference = "Stop"
$WorkDir = "C:\ProgramData\AutoCert\AD"
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

# 1. Store the issuing sub-CA & root chain locally and publish them in AD (NTAuthCertificates + root)
$SubCACert = @"
%s
"@
$ChainCert = @"
%s
"@

Set-Content -Path "$WorkDir\AutoCert-SubCA.cer" -Value $SubCACert -Encoding ASCII
if ($ChainCert.Trim() -ne "") {
  Set-Content -Path "$WorkDir\AutoCert-RootChain.cer" -Value $ChainCert -Encoding ASCII
  certutil -dspublish -f "$WorkDir\AutoCert-RootChain.cer" RootCA
}
certutil -dspublish -f "$WorkDir\AutoCert-SubCA.cer" SubCA
certutil -dspublish -f "$WorkDir\AutoCert-SubCA.cer" NTAuthCA

# 2. Register the native Windows Certificate Enrollment Policy (CEP on port 8445)
Write-Host 'AutoCert CEP Policy URL: %s'
Write-Host 'AutoCert GPO Enroll URL: %s'

# 3. Create the GPO script for computer & user auto-enrollment (including strong SID mapping)
$EnrollScript = @'
param([string]$Mode = "Computer")
$EnrollURL = '%s'
$User = '%s'
$Pass = $env:AUTOCERT_GPO_PASS
if (-not $Pass) { exit 0 }

$Template = if ($Mode -eq "User") { "ad_user" } else { "ad_computer" }
$CN = if ($Mode -eq "User") { "$env:USERNAME@$env:USERDNSDOMAIN" } else { "$env:COMPUTERNAME.$env:USERDNSDOMAIN" }
$SID = if ($Mode -eq "User") {
  ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
} else {
  (New-Object System.Security.Principal.NTAccount("$env:COMPUTERNAME$")).Translate([System.Security.Principal.SecurityIdentifier]).Value
}

$Inf = @"
[NewRequest]
Subject = "CN=$CN"
KeyLength = 2048
Exportable = FALSE
MachineKeySet = $($Mode -eq "Computer")
RequestType = PKCS10
"@
$InfPath = "$env:TEMP\autocert_req.inf"
$CsrPath = "$env:TEMP\autocert_req.csr"
Set-Content -Path $InfPath -Value $Inf -Encoding ASCII
certreq -new -f $InfPath $CsrPath | Out-Null
$CsrPem = Get-Content -Raw -Path $CsrPath

$Body = @{
  username   = $User
  password   = $Pass
  template   = $Template
  csr_pem    = $CsrPem
  object_sid = $SID
  upn        = $CN
} | ConvertTo-Json -Compress

$Resp = Invoke-RestMethod -Method Post -Uri $EnrollURL -ContentType "application/json" -Body $Body
$CertPath = "$env:TEMP\autocert_issued.cer"
Set-Content -Path $CertPath -Value $Resp.cert_pem -Encoding ASCII
certreq -accept $CertPath | Out-Null
Remove-Item -Force $InfPath,$CsrPath,$CertPath -ErrorAction SilentlyContinue
'@

Set-Content -Path "$WorkDir\Invoke-AutoCertEnroll.ps1" -Value $EnrollScript -Encoding UTF8
Write-Host "GPO package ready in $WorkDir. Roll it out with New-GPO '$GPOName' as a computer/user task."
`, psSingleQuote(cfg.ProvisionerUser), strings.TrimSpace(ca.CertPEM), strings.TrimSpace(ca.ChainPEM), psSingleQuote(cepURL), psSingleQuote(gpoEnrollURL), psSingleQuote(gpoEnrollURL), psSingleQuote(cfg.ProvisionerUser))

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="Deploy-AutoCertGPO.ps1"`)
	_, _ = w.Write([]byte(script))
}
