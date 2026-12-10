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
	"github.com/mawi-ch/AutoCert/internal/deploy/winps"
)

// LocalInstaller performs privileged certificate installations LOCALLY on Windows and Linux servers
// (domain controller LDAPS/KDC, Microsoft Exchange, Windows NPS RADIUS, Microsoft RDS/terminal server, IIS & Linux),
// so NO domain admin credentials have to be stored on the central AutoCert server.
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
		return nil, fmt.Errorf("unknown local agent installer: %s", connectorType)
	}
}

// 1. Windows domain controller (LDAPS port 636 & KDC Kerberos including an immediate RootDSE reload without reboot)
func (li *LocalInstaller) installWindowsDomainController(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage) (*deploy.DeployResult, error) {
	var cfg struct {
		EnableNTDSStore bool `json:"enable_ntds_store"`
	}
	_ = json.Unmarshal(rawCfg, &cfg)

	env, prelude, err := buildWinCertImportPrelude(bundle)
	if err != nil {
		return nil, err
	}
	ntdsBlock := ""
	if cfg.EnableNTDSStore {
		ntdsBlock = `
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
namespace AutoCertNative {
    public static class Crypt32 {
        [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr CertOpenStore(IntPtr lpszStoreProvider, uint dwEncodingType, IntPtr hCryptProv, uint dwFlags, string pvPara);
        [DllImport("crypt32.dll", SetLastError = true)]
        public static extern bool CertAddCertificateContextToStore(IntPtr hCertStore, IntPtr pCertContext, uint dwAddDisposition, IntPtr ppStoreContext);
        [DllImport("crypt32.dll", SetLastError = true)]
        public static extern bool CertCloseStore(IntPtr hCertStore, uint dwFlags);
    }
}
"@
# CERT_STORE_PROV_SYSTEM (10), CERT_SYSTEM_STORE_SERVICES (0x50000), CERT_STORE_ADD_REPLACE_EXISTING (3)
$hStore = [AutoCertNative.Crypt32]::CertOpenStore([IntPtr]10, 0, [IntPtr]::Zero, 0x50000, "NTDS\My")
if ($hStore -eq [IntPtr]::Zero) { throw ("Failed to open NTDS\\My store: " + [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()) }
try {
    if (-not [AutoCertNative.Crypt32]::CertAddCertificateContextToStore($hStore, $importedCert.Handle, 3, [IntPtr]::Zero)) {
        throw ("Failed to add certificate to NTDS\\My store: " + [System.Runtime.InteropServices.Marshal]::GetLastWin32Error())
    }
} finally {
    [void][AutoCertNative.Crypt32]::CertCloseStore($hStore, 0)
}
`
	}
	script := prelude + ntdsBlock + `
# Reload the LDAPS certificate immediately via Active Directory RootDSE (no DC restart needed!)
$rootDSE = [ADSI]"LDAP://localhost/RootDSE"
$rootDSE.Put("renewServerCertificate", 1)
$rootDSE.SetInfo()
Write-Output ("DC_LDAPS_OK:" + $importedCert.Thumbprint)
`

	out, err := runPowerShell(ctx, script, env...)
	if err != nil {
		return nil, err
	}
	return &deploy.DeployResult{
		ObjectName: bundle.ThumbprintSHA1,
		MessageKey: "msg.deploy.ok_agent_dc", MessageArgs: []any{out},
		DeployedAt: time.Now().UTC(),
	}, nil
}

// 2. Microsoft Exchange Server (2016 / 2019 / Subscription Edition: SMTP, IIS, IMAP, POP)
func (li *LocalInstaller) installMicrosoftExchange(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage) (*deploy.DeployResult, error) {
	var cfg struct {
		Services string `json:"services"` // default: "SMTP,IIS"
	}
	_ = json.Unmarshal(rawCfg, &cfg)
	if cfg.Services == "" {
		cfg.Services = "SMTP,IIS"
	}

	env, prelude, err := buildWinCertImportPrelude(bundle)
	if err != nil {
		return nil, err
	}
	script := prelude + fmt.Sprintf(`
Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn -ErrorAction SilentlyContinue
Enable-ExchangeCertificate -Thumbprint $importedCert.Thumbprint -Services %s -Force -Confirm:$false
Write-Output ("EXCHANGE_OK:" + $importedCert.Thumbprint)
`, sanitizeTokenList(cfg.Services))

	out, err := runPowerShell(ctx, script, env...)
	if err != nil {
		return nil, err
	}
	return &deploy.DeployResult{
		ObjectName: bundle.ThumbprintSHA1,
		MessageKey: "msg.deploy.ok_agent_exchange", MessageArgs: []any{cfg.Services, out},
		DeployedAt: time.Now().UTC(),
	}, nil
}

// 3. Windows NPS (Network Policy Server / RADIUS 802.1X EAP-TLS & PEAP policy thumbprint update)
func (li *LocalInstaller) installWindowsNPS(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage) (*deploy.DeployResult, error) {
	var cfg struct {
		PreviousThumbprint string `json:"previous_thumbprint"`
	}
	_ = json.Unmarshal(rawCfg, &cfg)

	env, prelude, err := buildWinCertImportPrelude(bundle)
	if err != nil {
		return nil, err
	}
	script := prelude + fmt.Sprintf(`
$exportXml = Join-Path $env:TEMP ("autocert_nps_" + [guid]::NewGuid().ToString() + ".xml")
try {
    netsh nps export filename="$exportXml" exportPSK=YES | Out-Null
    [string]$xmlText = Get-Content -Raw -Path $exportXml
    $newHash = $importedCert.Thumbprint.ToLower()
    $oldHash = "%s".ToLower()
    if ($oldHash -ne "" -and $xmlText.Contains($oldHash)) {
        $xmlText = $xmlText.Replace($oldHash, $newHash)
        Set-Content -Path $exportXml -Value $xmlText -Encoding UTF8
        netsh nps import filename="$exportXml" | Out-Null
    }
} finally {
    Remove-Item -Force $exportXml -ErrorAction SilentlyContinue
}
Restart-Service -Name IAS -Force
Write-Output ("NPS_RADIUS_OK:" + $importedCert.Thumbprint)
`, sanitizeHex(cfg.PreviousThumbprint))

	out, err := runPowerShell(ctx, script, env...)
	if err != nil {
		return nil, err
	}
	return &deploy.DeployResult{
		ObjectName: bundle.ThumbprintSHA1,
		MessageKey: "msg.deploy.ok_agent_nps", MessageArgs: []any{out},
		DeployedAt: time.Now().UTC(),
	}, nil
}

// 4. Microsoft Remote Desktop Services / Terminal Server (RDGateway, RDWebAccess, RDBroker & RDSessionHost 3389)
func (li *LocalInstaller) installWindowsRDS(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage) (*deploy.DeployResult, error) {
	var cfg struct {
		Roles            []string `json:"roles"` // RDSessionHost, RDGateway, RDWebAccess, RDPublishing, RDRedirector
		ConnectionBroker string   `json:"connection_broker"`
	}
	_ = json.Unmarshal(rawCfg, &cfg)

	env, prelude, err := buildWinCertImportPrelude(bundle)
	if err != nil {
		return nil, err
	}
	script := prelude + winps.RDSRoles(cfg.Roles, cfg.ConnectionBroker) + `Write-Output ("RDS_OK:" + $importedCert.Thumbprint)`
	out, err := runPowerShell(ctx, script, env...)
	if err != nil {
		return nil, err
	}
	return &deploy.DeployResult{
		ObjectName: bundle.ThumbprintSHA1,
		MessageKey: "msg.deploy.ok_agent_rds", MessageArgs: []any{out},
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
	env, prelude, err := buildWinCertImportPrelude(bundle)
	if err != nil {
		return nil, err
	}
	script := prelude + winps.IISBinding(cfg.SiteName, cfg.HostHeader, cfg.Port) + `Write-Output ("IIS_OK:" + $importedCert.Thumbprint)`

	out, err := runPowerShell(ctx, script, env...)
	if err != nil {
		return nil, err
	}
	return &deploy.DeployResult{
		ObjectName: bundle.ThumbprintSHA1,
		MessageKey: "msg.deploy.ok_agent_iis", MessageArgs: []any{out},
		DeployedAt: time.Now().UTC(),
	}, nil
}

var defaultAllowedLinuxCertDirs = []string{
	"/etc/ssl",
	"/etc/pki",
	"/etc/nginx",
	"/etc/apache2",
	"/etc/httpd",
	"/etc/haproxy",
	"/etc/postfix",
	"/etc/dovecot",
	"/etc/autocert",
	"/opt/autocert",
	"/var/lib/autocert",
}

func allowedLinuxCertDirs() []string {
	dirs := append([]string(nil), defaultAllowedLinuxCertDirs...)
	if extra := strings.TrimSpace(os.Getenv("AUTOCERT_AGENT_ALLOWED_DIRS")); extra != "" {
		for _, raw := range strings.Split(extra, ",") {
			raw = strings.TrimSpace(raw)
			if raw != "" && filepath.IsAbs(raw) {
				dirs = append(dirs, filepath.Clean(raw))
			}
		}
	}
	return dirs
}

func isStrictSubpath(base, target string) bool {
	rel, err := filepath.Rel(filepath.Clean(base), filepath.Clean(target))
	if err != nil || rel == "." || rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func resolveAllowedAncestors(allowed []string) []string {
	out := make([]string, 0, len(allowed)*2)
	seen := map[string]bool{}
	for _, d := range allowed {
		c := filepath.Clean(d)
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
		if resolved, err := filepath.EvalSymlinks(c); err == nil {
			rc := filepath.Clean(resolved)
			if !seen[rc] {
				seen[rc] = true
				out = append(out, rc)
			}
		}
	}
	return out
}

func validateLinuxCertPath(p string) error {
	if p == "" {
		return errors.New("empty certificate path")
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return errors.New("path contains control characters")
		}
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("agent_linux path must be absolute: %s", p)
	}
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return fmt.Errorf("agent_linux path must not contain '..': %s", p)
		}
	}
	clean := filepath.Clean(p)
	allowed := allowedLinuxCertDirs()
	matchedBase := false
	for _, base := range allowed {
		if isStrictSubpath(base, clean) {
			matchedBase = true
			break
		}
	}
	if !matchedBase {
		return fmt.Errorf("agent_linux path outside allowed directories: %s", clean)
	}
	if fi, err := os.Lstat(clean); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("agent_linux refuses symlink target: %s", clean)
		}
		if fi.IsDir() {
			return fmt.Errorf("agent_linux target is a directory: %s", clean)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	resolvedAllowed := resolveAllowedAncestors(allowed)
	cur := filepath.Dir(clean)
	for {
		if fi, err := os.Lstat(cur); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				resolved, rErr := filepath.EvalSymlinks(cur)
				if rErr != nil {
					return fmt.Errorf("agent_linux could not resolve symlink %s: %w", cur, rErr)
				}
				cur = resolved
			} else if resolved, rErr := filepath.EvalSymlinks(cur); rErr == nil {
				cur = resolved
			}
			okResolved := false
			for _, base := range resolvedAllowed {
				if filepath.Clean(cur) == base || isStrictSubpath(base, cur) {
					okResolved = true
					break
				}
			}
			if !okResolved {
				return fmt.Errorf("agent_linux parent resolves outside allowed directories: %s", cur)
			}
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

func writeFileNoSymlink(path string, data []byte, perm os.FileMode) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("agent_linux refuses symlink target: %s", path)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".autocert-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// 6. Local Linux service (NGINX, Apache, Postfix, Dovecot, HAProxy, etc.)
func (li *LocalInstaller) installLinuxLocal(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage) (*deploy.DeployResult, error) {
	var cfg struct {
		FullChainPath string `json:"fullchain_path"`
		PrivKeyPath   string `json:"privkey_path"`
		ReloadCommand string `json:"reload_command"`
	}
	if err := json.Unmarshal(rawCfg, &cfg); err != nil || cfg.FullChainPath == "" || cfg.PrivKeyPath == "" {
		return nil, errors.New("agent_linux requires fullchain_path and privkey_path")
	}
	if err := validateLinuxCertPath(cfg.FullChainPath); err != nil {
		return nil, err
	}
	if err := validateLinuxCertPath(cfg.PrivKeyPath); err != nil {
		return nil, err
	}
	fullChainPath := filepath.Clean(cfg.FullChainPath)
	privKeyPath := filepath.Clean(cfg.PrivKeyPath)
	if err := os.MkdirAll(filepath.Dir(fullChainPath), 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(privKeyPath), 0o700); err != nil {
		return nil, err
	}
	if err := writeFileNoSymlink(fullChainPath, []byte(bundle.FullChainPEM), 0o644); err != nil {
		return nil, err
	}
	if err := writeFileNoSymlink(privKeyPath, []byte(bundle.PrivateKeyPEM), 0o600); err != nil {
		return nil, err
	}
	if cfg.ReloadCommand != "" {
		argv, perr := parseReloadCommand(cfg.ReloadCommand)
		if perr != nil {
			return nil, perr
		}
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("reload failed: %w (%s)", err, string(out))
		}
	}
	return &deploy.DeployResult{
		ObjectName: fullChainPath,
		MessageKey: "msg.deploy.ok_agent_linux",
		DeployedAt: time.Now().UTC(),
	}, nil
}

// buildWinCertImportPrelude imports certificate and key in memory (without a plain-text key file)
// into LocalMachine\My; PFX bytes and one-time password are passed via environment variables so
// they never appear on the PowerShell process command line.
func buildWinCertImportPrelude(bundle deploy.CertBundle) ([]string, string, error) {
	pfx, pw, err := winps.PFX(bundle.CertPEM, bundle.ChainPEM, bundle.PrivateKeyPEM)
	if err != nil {
		return nil, "", err
	}
	env := []string{
		"AUTOCERT_PFX_B64=" + base64.StdEncoding.EncodeToString(pfx),
		"AUTOCERT_PFX_PW=" + pw,
	}
	prelude := "$pfxB64 = $env:AUTOCERT_PFX_B64\n" +
		"$pfxPw = $env:AUTOCERT_PFX_PW\n" +
		"Remove-Item Env:AUTOCERT_PFX_B64,Env:AUTOCERT_PFX_PW -ErrorAction SilentlyContinue\n" +
		winps.ImportScript
	return env, prelude, nil
}

func runPowerShell(ctx context.Context, script string, extraEnv ...string) (string, error) {
	if runtime.GOOS != "windows" {
		return "", errors.New("Windows connector can only run on Windows")
	}
	// Prefer Windows PowerShell 5.1 (required by Exchange snap-in, WebAdministration, RemoteDesktop, DnsServer).
	shell := "powershell.exe"
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		if _, pErr := exec.LookPath("pwsh.exe"); pErr == nil {
			shell = "pwsh.exe"
		}
	}
	cmd := exec.CommandContext(ctx, shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-")
	cmd.Stdin = strings.NewReader(script + "\n")
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("powershell error: %w (%s)", err, strings.TrimSpace(string(out)))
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
