package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/deploy"
)

// LocalInstaller führt privilegierte Zertifikatsinstallationen LOKAL auf Windows- und Linux-Servern aus
// (Domain Controller LDAPS/KDC, Microsoft Exchange, Windows NPS RADIUS, Microsoft RDS/Terminalserver, IIS & Linux),
// sodass auf dem zentralen AutoCert-Server KEINE Domain-Admin-Zugangsdaten gespeichert werden müssen!
type LocalInstaller struct {
	WorkDir string
}

func NewLocalInstaller(workDir string) *LocalInstaller {
	if workDir == "" {
		workDir = os.TempDir()
	}
	return &LocalInstaller{WorkDir: workDir}
}

func (li *LocalInstaller) Install(ctx context.Context, connectorType string, bundle deploy.CertBundle, rawCfg json.RawMessage) (*deploy.DeployResult, error) {
	switch connectorType {
	case "agent_windows_dc":
		return li.installWindowsDomainController(ctx, bundle, rawCfg)
	case "agent_exchange":
		return li.installMicrosoftExchange(ctx, bundle, rawCfg)
	case "agent_windows_nps":
		return li.installWindowsNPS(ctx, bundle, rawCfg)
	case "agent_windows_rds":
		return li.installWindowsRDS(ctx, bundle, rawCfg)
	case "agent_windows_iis":
		return li.installWindowsIIS(ctx, bundle, rawCfg)
	case "agent_linux":
		return li.installLinuxLocal(ctx, bundle, rawCfg)
	default:
		return nil, fmt.Errorf("unbekannter lokaler Agent-Installer: %s", connectorType)
	}
}

// 1. Windows Domain Controller (LDAPS Port 636 & KDC Kerberos inkl. sofortigem RootDSE Reload ohne Reboot!)
func (li *LocalInstaller) installWindowsDomainController(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage) (*deploy.DeployResult, error) {
	var cfg struct {
		EnableNTDSStore bool `json:"enable_ntds_store"`
	}
	_ = json.Unmarshal(rawCfg, &cfg)

	script := buildWinCertImportPrelude(bundle) + fmt.Sprintf(`
if ($%t) {
    $ntdsStore = New-Object System.Security.Cryptography.X509Certificates.X509Store("MY", "LocalMachine")
    $ntdsStore.Open("ReadWrite")
    $ntdsStore.Add($importedCert)
    $ntdsStore.Close()
}
# Sofortiges Neuladen des LDAPS-Zertifikats über Active Directory RootDSE (kein DC-Neustart nötig!)
$rootDSE = [ADSI]"LDAP://localhost/RootDSE"
$rootDSE.Put("renewServerCertificate", 1)
$rootDSE.SetInfo()
Write-Output ("DC_LDAPS_OK:" + $importedCert.Thumbprint)
`, cfg.EnableNTDSStore)

	out, err := runPowerShell(ctx, script)
	if err != nil {
		return nil, err
	}
	return &deploy.DeployResult{
		ObjectName: bundle.ThumbprintSHA1,
		Message:    "Windows Domain Controller Zertifikat installiert und LDAPS via RootDSE sofort aktualisiert: " + out,
		DeployedAt: time.Now().UTC(),
	}, nil
}

// 2. Microsoft Exchange Server (2016 / 2019 / Subscription Edition: SMTP, IIS, IMAP, POP)
func (li *LocalInstaller) installMicrosoftExchange(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage) (*deploy.DeployResult, error) {
	var cfg struct {
		Services string `json:"services"` // Standard: "SMTP,IIS"
	}
	_ = json.Unmarshal(rawCfg, &cfg)
	if cfg.Services == "" {
		cfg.Services = "SMTP,IIS"
	}

	script := buildWinCertImportPrelude(bundle) + fmt.Sprintf(`
Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn -ErrorAction SilentlyContinue
Enable-ExchangeCertificate -Thumbprint $importedCert.Thumbprint -Services %s -Force -Confirm:$false
Write-Output ("EXCHANGE_OK:" + $importedCert.Thumbprint)
`, sanitizeTokenList(cfg.Services))

	out, err := runPowerShell(ctx, script)
	if err != nil {
		return nil, err
	}
	return &deploy.DeployResult{
		ObjectName: bundle.ThumbprintSHA1,
		Message:    "Microsoft Exchange Zertifikat aktiviert (" + cfg.Services + "): " + out,
		DeployedAt: time.Now().UTC(),
	}, nil
}

// 3. Windows NPS (Network Policy Server / RADIUS 802.1X EAP-TLS & PEAP Richtlinien-Thumbprint-Update)
func (li *LocalInstaller) installWindowsNPS(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage) (*deploy.DeployResult, error) {
	var cfg struct {
		PreviousThumbprint string `json:"previous_thumbprint"`
	}
	_ = json.Unmarshal(rawCfg, &cfg)

	script := buildWinCertImportPrelude(bundle) + fmt.Sprintf(`
$exportXml = Join-Path $env:TEMP ("autocert_nps_" + [guid]::NewGuid().ToString() + ".xml")
netsh nps export filename="$exportXml" exportPSK=YES | Out-Null
[string]$xmlText = Get-Content -Raw -Path $exportXml
$newHash = $importedCert.Thumbprint.ToLower()
$oldHash = "%s".ToLower()
if ($oldHash -ne "" -and $xmlText.Contains($oldHash)) {
    $xmlText = $xmlText.Replace($oldHash, $newHash)
    Set-Content -Path $exportXml -Value $xmlText -Encoding UTF8
    netsh nps import filename="$exportXml" | Out-Null
}
Remove-Item -Force $exportXml -ErrorAction SilentlyContinue
Restart-Service -Name IAS -Force
Write-Output ("NPS_RADIUS_OK:" + $importedCert.Thumbprint)
`, sanitizeHex(cfg.PreviousThumbprint))

	out, err := runPowerShell(ctx, script)
	if err != nil {
		return nil, err
	}
	return &deploy.DeployResult{
		ObjectName: bundle.ThumbprintSHA1,
		Message:    "Windows NPS RADIUS EAP-Zertifikat eingebunden und IAS-Dienst aktualisiert: " + out,
		DeployedAt: time.Now().UTC(),
	}, nil
}

// 4. Microsoft Remote Desktop Services / Terminalserver (RDGateway, RDWebAccess, RDBroker & RDSessionHost 3389)
func (li *LocalInstaller) installWindowsRDS(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage) (*deploy.DeployResult, error) {
	var cfg struct {
		Roles            []string `json:"roles"` // RDSessionHost, RDGateway, RDWebAccess, RDPublishing, RDRedirector
		ConnectionBroker string   `json:"connection_broker"`
	}
	_ = json.Unmarshal(rawCfg, &cfg)
	if len(cfg.Roles) == 0 {
		cfg.Roles = []string{"RDSessionHost"}
	}

	var roleCmds strings.Builder
	for _, role := range cfg.Roles {
		switch role {
		case "RDSessionHost":
			roleCmds.WriteString(`
$ts = Get-CimInstance -Namespace "root/cimv2/TerminalServices" -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'"
Set-CimInstance -InputObject $ts -Property @{SSLCertificateSHA1Hash=$importedCert.Thumbprint}
`)
		case "RDGateway", "RDWebAccess", "RDPublishing", "RDRedirector":
			cb := sanitizeHexOrFQDN(cfg.ConnectionBroker)
			roleCmds.WriteString(fmt.Sprintf(`
Import-Module RemoteDesktop
Set-RDCertificate -Role %s -Thumbprint $importedCert.Thumbprint -ConnectionBroker '%s' -Force
`, role, cb))
		}
	}

	script := buildWinCertImportPrelude(bundle) + roleCmds.String() + `Write-Output ("RDS_OK:" + $importedCert.Thumbprint)`
	out, err := runPowerShell(ctx, script)
	if err != nil {
		return nil, err
	}
	return &deploy.DeployResult{
		ObjectName: bundle.ThumbprintSHA1,
		Message:    "Microsoft RDS / Terminalserver Rollen aktualisiert: " + out,
		DeployedAt: time.Now().UTC(),
	}, nil
}

// 5. Microsoft IIS HTTPS SNI/Site-Binding
func (li *LocalInstaller) installWindowsIIS(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage) (*deploy.DeployResult, error) {
	var cfg struct {
		SiteName   string `json:"site_name"`
		HostHeader string `json:"host_header"`
		Port       int    `json:"port"`
	}
	_ = json.Unmarshal(rawCfg, &cfg)
	if cfg.SiteName == "" {
		cfg.SiteName = "Default Web Site"
	}
	if cfg.Port == 0 {
		cfg.Port = 443
	}

	script := buildWinCertImportPrelude(bundle) + fmt.Sprintf(`
Import-Module WebAdministration
$binding = Get-WebBinding -Name '%s' -Protocol "https" -Port %d -HostHeader '%s' -ErrorAction SilentlyContinue
if (-not $binding) {
    New-WebBinding -Name '%s' -Protocol "https" -Port %d -HostHeader '%s' -SslFlags 1 | Out-Null
    $binding = Get-WebBinding -Name '%s' -Protocol "https" -Port %d -HostHeader '%s'
}
$binding.AddSslCertificate($importedCert.Thumbprint, "my")
Write-Output ("IIS_OK:" + $importedCert.Thumbprint)
`, sanitizeHexOrFQDN(cfg.SiteName), cfg.Port, sanitizeHexOrFQDN(cfg.HostHeader),
		sanitizeHexOrFQDN(cfg.SiteName), cfg.Port, sanitizeHexOrFQDN(cfg.HostHeader),
		sanitizeHexOrFQDN(cfg.SiteName), cfg.Port, sanitizeHexOrFQDN(cfg.HostHeader))

	out, err := runPowerShell(ctx, script)
	if err != nil {
		return nil, err
	}
	return &deploy.DeployResult{
		ObjectName: bundle.ThumbprintSHA1,
		Message:    "Microsoft IIS HTTPS-Binding aktualisiert: " + out,
		DeployedAt: time.Now().UTC(),
	}, nil
}

// 6. Lokaler Linux-Dienst (NGINX, Apache, Postfix, Dovecot, HAProxy etc.)
func (li *LocalInstaller) installLinuxLocal(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage) (*deploy.DeployResult, error) {
	var cfg struct {
		FullChainPath string `json:"fullchain_path"`
		PrivKeyPath   string `json:"privkey_path"`
		ReloadCommand string `json:"reload_command"`
	}
	if err := json.Unmarshal(rawCfg, &cfg); err != nil || cfg.FullChainPath == "" || cfg.PrivKeyPath == "" {
		return nil, errors.New("agent_linux erfordert fullchain_path und privkey_path")
	}
	if err := os.MkdirAll(filepath.Dir(cfg.FullChainPath), 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(cfg.PrivKeyPath), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(cfg.FullChainPath, []byte(bundle.FullChainPEM), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(cfg.PrivKeyPath, []byte(bundle.PrivateKeyPEM), 0o600); err != nil {
		return nil, err
	}
	if cfg.ReloadCommand != "" {
		argv, perr := parseReloadCommand(cfg.ReloadCommand)
		if perr != nil {
			return nil, perr
		}
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("reload fehlgeschlagen: %w (%s)", err, string(out))
		}
	}
	return &deploy.DeployResult{
		ObjectName: cfg.FullChainPath,
		Message:    "Lokales Linux-Zertifikat installiert und Dienst neu geladen",
		DeployedAt: time.Now().UTC(),
	}, nil
}

// buildWinCertImportPrelude importiert PEM-Zertifikat + Private Key via .NET X509Certificate2::CreateFromPem direkt
// im Speicher in Cert:\LocalMachine\My (ohne ungeschützte Klartext-Keydateien auf der Festplatte!).
func buildWinCertImportPrelude(bundle deploy.CertBundle) string {
	certB64 := base64.StdEncoding.EncodeToString([]byte(bundle.FullChainPEM))
	keyB64 := base64.StdEncoding.EncodeToString([]byte(bundle.PrivateKeyPEM))
	return fmt.Sprintf(`$ErrorActionPreference = "Stop"
$certPem = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("%s"))
$keyPem  = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("%s"))
$ephemeral = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($certPem, $keyPem)
$pfxBytes = $ephemeral.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx)
$flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::MachineKeySet -bor [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet -bor [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
$importedCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($pfxBytes, "", $flags)
$store = New-Object System.Security.Cryptography.X509Certificates.X509Store("My", "LocalMachine")
$store.Open("ReadWrite")
$store.Add($importedCert)
$store.Close()
`, certB64, keyB64)
}

func runPowerShell(ctx context.Context, script string) (string, error) {
	if runtime.GOOS != "windows" {
		return "", errors.New("Windows-Konnektor kann nur unter Windows ausgeführt werden")
	}
	shell := "powershell.exe"
	if _, err := exec.LookPath("pwsh.exe"); err == nil {
		shell = "pwsh.exe"
	}
	cmd := exec.CommandContext(ctx, shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("powershell fehler: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func sanitizeTokenList(s string) string {
	var clean []rune
	for _, r := range s {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == ',' {
			clean = append(clean, r)
		}
	}
	return string(clean)
}

func sanitizeHex(s string) string {
	var clean []rune
	for _, r := range s {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') {
			clean = append(clean, r)
		}
	}
	return string(clean)
}

func sanitizeHexOrFQDN(s string) string {
	return strings.ReplaceAll(s, "'", "")
}
