package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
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

	_, port, portErr := net.SplitHostPort(p.Cfg.WinCAListenAddr)
	if portErr != nil || port == "" {
		port = "8445"
	}
	winCAURL := "https://" + net.JoinHostPort(p.Cfg.BaseDomain, port)
	cepURL := winCAURL + "/ADPolicyProvider_CEP_UsernamePassword/service.svc/CEP"
	gpoEnrollURL := winCAURL + "/ad-enroll/v1/gpo-enroll"

	script := fmt.Sprintf(`<#
.SYNOPSIS
  AutoCert Active Directory GPO Auto-Enrollment Deployment (v0.9.8-alpha)
  Replaces a classic Microsoft Windows CA for computer, user & DC certificates.
#>
[CmdletBinding()]
param(
  [string]$ProvisionerUser = '%s',
  [string]$GPOName = "AutoCert-PKI-AutoEnrollment"
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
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
$chainBlocks = [regex]::Matches($ChainCert, '-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----')
for ($i = 0; $i -lt $chainBlocks.Count; $i++) {
  $chainFile = "$WorkDir\AutoCert-Chain-$i.cer"
  Set-Content -Path $chainFile -Value $chainBlocks[$i].Value -Encoding ASCII
  certutil -dspublish -f $chainFile RootCA
  if ($LASTEXITCODE -ne 0) { throw "certutil RootCA dspublish failed ($LASTEXITCODE)" }
}
certutil -dspublish -f "$WorkDir\AutoCert-SubCA.cer" SubCA
if ($LASTEXITCODE -ne 0) { throw "certutil SubCA dspublish failed ($LASTEXITCODE)" }
certutil -dspublish -f "$WorkDir\AutoCert-SubCA.cer" NTAuthCA
if ($LASTEXITCODE -ne 0) { throw "certutil NTAuthCA dspublish failed ($LASTEXITCODE)" }

# 2. Register the native Windows Certificate Enrollment Policy (CEP on port 8445)
Write-Host 'AutoCert CEP Policy URL: %s'
Write-Host 'AutoCert GPO Enroll URL: %s'

# 3. Create the GPO script for computer & user auto-enrollment (including strong SID mapping)
$EnrollScript = @'
param(
  [string]$Mode = "Computer",
  [switch]$Force
)
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$EnrollURL = '%s'
$User = '%s'
$Pass = $env:AUTOCERT_GPO_PASS
if (-not $Pass) { exit 0 }

$Template = if ($Mode -eq "User") { "ad_user" } else { "ad_computer" }
$FQDN = "$env:COMPUTERNAME.$env:USERDNSDOMAIN"
try {
  $resolved = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName.TrimEnd('.')
  if ($resolved) { $FQDN = $resolved }
} catch {}
$CN = if ($Mode -eq "User") { "$env:USERNAME@$env:USERDNSDOMAIN" } else { $FQDN }
$SID = if ($Mode -eq "User") {
  ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
} else {
  (New-Object System.Security.Principal.NTAccount("$env:COMPUTERNAME$")).Translate([System.Security.Principal.SecurityIdentifier]).Value
}

$StorePath = if ($Mode -eq "User") { "Cert:\CurrentUser\My" } else { "Cert:\LocalMachine\My" }
if (-not $Force) {
  $valid = Get-ChildItem -Path $StorePath -ErrorAction SilentlyContinue | Where-Object {
    $_.Subject -like "CN=$CN*" -and $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date).AddDays(30)
  }
  if ($valid) { exit 0 }
}

$SanExt = if ($Mode -eq "User") {
  '_continue_ = "upn=' + $CN + '&"'
} else {
  '_continue_ = "dns=' + $FQDN + '&"' + [Environment]::NewLine + '_continue_ = "dns=' + $env:COMPUTERNAME + '&"'
}

$Inf = @"
[NewRequest]
Subject = "CN=$CN"
KeyLength = 2048
Exportable = FALSE
MachineKeySet = $($Mode -eq "Computer")
RequestType = PKCS10
[Extensions]
2.5.29.17 = "{text}"
$SanExt
"@

$TempDir = Join-Path $env:ProgramData "AutoCert\AD\tmp"
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null
$RunId = [guid]::NewGuid().ToString("N")
$InfPath = Join-Path $TempDir "req_$RunId.inf"
$CsrPath = Join-Path $TempDir "req_$RunId.csr"
$CertPath = Join-Path $TempDir "issued_$RunId.cer"
try {
  Set-Content -Path $InfPath -Value $Inf -Encoding ASCII
  certreq -new -f $InfPath $CsrPath | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "certreq -new failed ($LASTEXITCODE)" }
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
  Set-Content -Path $CertPath -Value $Resp.cert_pem -Encoding ASCII
  if ($Mode -eq "Computer") {
    certreq -accept -machine $CertPath | Out-Null
  } else {
    certreq -accept -user $CertPath | Out-Null
  }
  if ($LASTEXITCODE -ne 0) { throw "certreq -accept failed ($LASTEXITCODE)" }
} finally {
  Remove-Item -Force $InfPath,$CsrPath,$CertPath -ErrorAction SilentlyContinue
}
'@

Set-Content -Path "$WorkDir\Invoke-AutoCertEnroll.ps1" -Value $EnrollScript -Encoding UTF8
Write-Host "GPO package ready in $WorkDir. Set AUTOCERT_GPO_PASS via GPO/GPP environment or Task Scheduler and invoke Invoke-AutoCertEnroll.ps1 via New-GPO '$GPOName'."
`, psSingleQuote(cfg.ProvisionerUser), strings.TrimSpace(ca.CertPEM), strings.TrimSpace(ca.ChainPEM), psSingleQuote(cepURL), psSingleQuote(gpoEnrollURL), psSingleQuote(gpoEnrollURL), psSingleQuote(cfg.ProvisionerUser))

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="Deploy-AutoCertGPO.ps1"`)
	_, _ = w.Write([]byte(script))
}
