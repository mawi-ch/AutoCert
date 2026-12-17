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

func (li *LocalInstaller) Install(ctx context.Context, connectorType string, bundle deploy.CertBundle, rawCfg, rawCreds json.RawMessage) (*deploy.DeployResult, error) {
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
	case "agent_windows_iis_ccs":
		return installIISCentralStore(bundle, rawCfg, rawCreds)
	case "agent_linux":
		return li.installLinuxLocal(ctx, bundle, rawCfg)
	default:
		return nil, fmt.Errorf("unknown local agent installer: %s", connectorType)
	}
}

// decodeConfig parses a target config. An empty config means defaults; a malformed one aborts the deployment, so a
// broken target never falls back to defaults such as "Default Web Site" and changes the wrong binding.
func decodeConfig(raw json.RawMessage, cfg any) error {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, cfg); err != nil {
		return fmt.Errorf("invalid target configuration: %w", err)
	}
	return nil
}

// 1. Windows domain controller (LDAPS port 636 & KDC Kerberos including an immediate RootDSE reload without reboot)
func (li *LocalInstaller) installWindowsDomainController(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage) (*deploy.DeployResult, error) {
	var cfg struct {
		EnableNTDSStore bool `json:"enable_ntds_store"`
	}
	if err := decodeConfig(rawCfg, &cfg); err != nil {
		return nil, err
	}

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
	if err := decodeConfig(rawCfg, &cfg); err != nil {
		return nil, err
	}
	services, err := validateExchangeServices(cfg.Services)
	if err != nil {
		return nil, err
	}

	env, prelude, err := buildWinCertImportPrelude(bundle)
	if err != nil {
		return nil, err
	}
	script := prelude + fmt.Sprintf(`
Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn -ErrorAction SilentlyContinue
Enable-ExchangeCertificate -Thumbprint $importedCert.Thumbprint -Services %s -Force -Confirm:$false
Write-Output ("EXCHANGE_OK:" + $importedCert.Thumbprint)
`, services)

	out, err := runPowerShell(ctx, script, env...)
	if err != nil {
		return nil, err
	}
	return &deploy.DeployResult{
		ObjectName: bundle.ThumbprintSHA1,
		MessageKey: "msg.deploy.ok_agent_exchange", MessageArgs: []any{services, out},
		DeployedAt: time.Now().UTC(),
	}, nil
}

var allowedExchangeServices = map[string]string{
	"SMTP":         "SMTP",
	"IIS":          "IIS",
	"IMAP":         "IMAP",
	"POP":          "POP",
	"UM":           "UM",
	"UMCALLROUTER": "UMCallRouter",
	"FEDERATION":   "Federation",
}

func validateExchangeServices(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "SMTP,IIS", nil
	}
	var out []string
	seen := map[string]bool{}
	for _, tok := range strings.Split(raw, ",") {
		k := strings.ToUpper(strings.TrimSpace(tok))
		if k == "" {
			continue
		}
		canon, ok := allowedExchangeServices[k]
		if !ok {
			return "", fmt.Errorf("agent_exchange: invalid service %q (allowed: SMTP, IIS, IMAP, POP, UM, UMCallRouter, Federation)", tok)
		}
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	if len(out) == 0 {
		return "", errors.New("agent_exchange: at least one service must be specified")
	}
	return strings.Join(out, ","), nil
}

// 3. Windows NPS (Network Policy Server / RADIUS 802.1X EAP-TLS & PEAP policy thumbprint update)
func (li *LocalInstaller) installWindowsNPS(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage) (*deploy.DeployResult, error) {
	var cfg struct {
		PreviousThumbprint string `json:"previous_thumbprint"`
	}
	if err := decodeConfig(rawCfg, &cfg); err != nil {
		return nil, err
	}
	if cfg.PreviousThumbprint == "" {
		cfg.PreviousThumbprint = bundle.PreviousThumbprintSHA1
	}

	env, prelude, err := buildWinCertImportPrelude(bundle)
	if err != nil {
		return nil, err
	}
	script := prelude + fmt.Sprintf(`
$tmpDir = Join-Path $env:ProgramData "AutoCert\nps_tmp"
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
icacls $tmpDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
$exportXml = Join-Path $tmpDir ("autocert_nps_" + [guid]::NewGuid().ToString() + ".xml")
try {
    netsh nps export filename="$exportXml" exportPSK=YES | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "netsh nps export failed with exit code $LASTEXITCODE" }
    [string]$xmlText = Get-Content -Raw -Path $exportXml
    $newHash = $importedCert.Thumbprint.ToLower()
    $oldHash = "%s".ToLower()
    if ($oldHash -eq "") {
        $m = [regex]::Match($xmlText, '(?i)([0-9a-f]{40})')
        if ($m.Success) { $oldHash = $m.Groups[1].Value.ToLower() }
    }
    if ($oldHash -ne "" -and $oldHash -ne $newHash -and ($xmlText -match ("(?i)" + [regex]::Escape($oldHash)))) {
        $xmlText = [regex]::Replace($xmlText, "(?i)" + [regex]::Escape($oldHash), $newHash)
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($exportXml, $xmlText, $utf8NoBom)
        netsh nps import filename="$exportXml" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "netsh nps import failed with exit code $LASTEXITCODE" }
    }
} finally {
    Remove-Item -LiteralPath $exportXml -Force -ErrorAction SilentlyContinue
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
		Roles            json.RawMessage `json:"roles"` // []string or comma-separated string
		ConnectionBroker string          `json:"connection_broker"`
	}
	if err := decodeConfig(rawCfg, &cfg); err != nil {
		return nil, err
	}
	var roles []string
	if len(cfg.Roles) > 0 {
		if err := json.Unmarshal(cfg.Roles, &roles); err != nil {
			var s string
			if json.Unmarshal(cfg.Roles, &s) == nil {
				for _, part := range strings.Split(s, ",") {
					if part = strings.TrimSpace(part); part != "" {
						roles = append(roles, part)
					}
				}
			}
		}
	}

	env, prelude, err := buildWinCertImportPrelude(bundle)
	if err != nil {
		return nil, err
	}
	script := prelude + winps.RDSRoles(roles, cfg.ConnectionBroker) + `Write-Output ("RDS_OK:" + $importedCert.Thumbprint)`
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
		SiteName       string `json:"site_name"`
		HostHeader     string `json:"host_header"`
		Port           int    `json:"port"`
		RemoveReplaced bool   `json:"remove_replaced"`
	}
	if err := decodeConfig(rawCfg, &cfg); err != nil {
		return nil, err
	}
	env, prelude, err := buildWinCertImportPrelude(bundle)
	if err != nil {
		return nil, err
	}
	script := prelude + winps.IISBinding(cfg.SiteName, cfg.HostHeader, cfg.Port)
	if cfg.RemoveReplaced {
		script += winps.RemoveReplaced(bundle.PreviousThumbprintSHA1)
	}
	script += `Write-Output ("IIS_OK:" + $importedCert.Thumbprint)`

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
	if os.Getenv("AUTOCERT_AGENT_CONTAINER") == "1" {
		dirs = append(dirs, "/certs")
	}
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
	baseLower := strings.ToLower(filepath.Base(clean))
	if baseLower == "agent.crt" || baseLower == "agent.key" || strings.HasSuffix(baseLower, ".conf") || strings.HasSuffix(baseLower, ".cfg") {
		return fmt.Errorf("agent_linux refuses overwriting protected agent or config file: %s", clean)
	}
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
		FullChainPath   string `json:"fullchain_path"`
		PrivKeyPath     string `json:"privkey_path"`
		CombinedPEMPath string `json:"combined_pem_path"`
		TestCommand     string `json:"test_command"`
		ReloadCommand   string `json:"reload_command"`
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
	if cfg.CombinedPEMPath != "" {
		if err := validateLinuxCertPath(cfg.CombinedPEMPath); err != nil {
			return nil, err
		}
	}
	var testArgv, reloadArgv []string
	if strings.TrimSpace(cfg.TestCommand) != "" {
		var perr error
		testArgv, perr = parseReloadCommand(cfg.TestCommand)
		if perr != nil {
			return nil, perr
		}
	}
	if strings.TrimSpace(cfg.ReloadCommand) != "" {
		var perr error
		reloadArgv, perr = parseReloadCommand(cfg.ReloadCommand)
		if perr != nil {
			return nil, perr
		}
	}

	fullChainPath := filepath.Clean(cfg.FullChainPath)
	privKeyPath := filepath.Clean(cfg.PrivKeyPath)
	combinedPath := ""
	if cfg.CombinedPEMPath != "" {
		combinedPath = filepath.Clean(cfg.CombinedPEMPath)
	}

	prevFull, hadFull := readOptionalFile(fullChainPath)
	prevKey, hadKey := readOptionalFile(privKeyPath)
	var prevComb []byte
	var hadComb bool
	if combinedPath != "" {
		prevComb, hadComb = readOptionalFile(combinedPath)
	}

	if err := os.MkdirAll(filepath.Dir(fullChainPath), 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(privKeyPath), 0o700); err != nil {
		return nil, err
	}
	if combinedPath != "" {
		if err := os.MkdirAll(filepath.Dir(combinedPath), 0o700); err != nil {
			return nil, err
		}
	}
	if err := writeFileNoSymlink(fullChainPath, []byte(bundle.FullChainPEM), 0o644); err != nil {
		return nil, err
	}
	if err := writeFileNoSymlink(privKeyPath, []byte(bundle.PrivateKeyPEM), 0o600); err != nil {
		restoreOptionalFile(fullChainPath, prevFull, hadFull, 0o644)
		return nil, err
	}
	if combinedPath != "" {
		combined := strings.TrimSpace(bundle.FullChainPEM) + "\n" + strings.TrimSpace(bundle.PrivateKeyPEM) + "\n"
		if err := writeFileNoSymlink(combinedPath, []byte(combined), 0o600); err != nil {
			restoreOptionalFile(fullChainPath, prevFull, hadFull, 0o644)
			restoreOptionalFile(privKeyPath, prevKey, hadKey, 0o600)
			return nil, err
		}
	}

	rollback := func() {
		restoreOptionalFile(fullChainPath, prevFull, hadFull, 0o644)
		restoreOptionalFile(privKeyPath, prevKey, hadKey, 0o600)
		if combinedPath != "" {
			restoreOptionalFile(combinedPath, prevComb, hadComb, 0o600)
		}
	}
	if len(testArgv) > 0 {
		cmd := exec.CommandContext(ctx, testArgv[0], testArgv[1:]...)
		if out, err := cmd.CombinedOutput(); err != nil {
			rollback()
			return nil, fmt.Errorf("test_command failed (rolled back): %w (%s)", err, string(out))
		}
	}
	if len(reloadArgv) > 0 {
		cmd := exec.CommandContext(ctx, reloadArgv[0], reloadArgv[1:]...)
		if out, err := cmd.CombinedOutput(); err != nil {
			rollback()
			return nil, fmt.Errorf("reload failed (rolled back): %w (%s)", err, string(out))
		}
	}
	return &deploy.DeployResult{
		ObjectName: fullChainPath,
		MessageKey: "msg.deploy.ok_agent_linux",
		DeployedAt: time.Now().UTC(),
	}, nil
}

func readOptionalFile(path string) ([]byte, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	return b, true
}

func restoreOptionalFile(path string, prev []byte, had bool, perm os.FileMode) {
	if had {
		_ = writeFileNoSymlink(path, prev, perm)
	} else {
		_ = os.Remove(path)
	}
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

func sanitizeHex(s string) string {
	var clean []rune
	for _, r := range s {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') {
			clean = append(clean, r)
		}
	}
	return string(clean)
}
