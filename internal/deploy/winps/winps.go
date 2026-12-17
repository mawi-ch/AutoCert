// Package winps creates the PowerShell building blocks with which the agent (local) and the WinRM connector (remote)
// import a certificate into Windows and bind it to IIS or RDS – both use the same scripts.
// All scripts also run under Windows PowerShell 5.1 (.NET Framework), not only under pwsh.
package winps

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/pki"
	"software.sslmate.com/src/go-pkcs12"
)

// Quote returns s as a PowerShell string in single quotes (no variable expansion).
// Control characters are removed so a value cannot start a new command line.
func Quote(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	// Typographic quotes also end a string in PowerShell.
	r := strings.NewReplacer("'", "''", "‘", "''", "’", "''", "‚", "''", "‛", "''")
	return "'" + r.Replace(s) + "'"
}

// PFX packs certificate, chain and key with a 192-bit random one-time password using modern AES-256/SHA-256 encryption.
func PFX(certPEM, chainPEM, keyPEM string) (pfx []byte, password string, err error) {
	return PFXWithOptions(certPEM, chainPEM, keyPEM, false)
}

// PFXWithOptions packs certificate, chain and key, optionally using LegacyDES (3DES/RC2/SHA-1) for Windows Server 2016 and older.
func PFXWithOptions(certPEM, chainPEM, keyPEM string, legacy bool) (pfx []byte, password string, err error) {
	leaf, err := pki.ParseCertPEM(certPEM)
	if err != nil {
		return nil, "", fmt.Errorf("invalid certificate: %w", err)
	}
	key, err := pki.ParsePrivateKeyPEM([]byte(keyPEM))
	if err != nil {
		return nil, "", fmt.Errorf("invalid private key: %w", err)
	}
	var cas []*x509.Certificate
	for rest := []byte(chainPEM); ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if c, pErr := x509.ParseCertificate(blk.Bytes); blk.Type == "CERTIFICATE" && pErr == nil && !c.Equal(leaf) {
			cas = append(cas, c)
		}
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return nil, "", err
	}
	password = hex.EncodeToString(buf)
	enc := pkcs12.Modern
	if legacy {
		enc = pkcs12.LegacyDES
	}
	pfx, err = enc.Encode(key, leaf, cas, password)
	if err != nil {
		return nil, "", fmt.Errorf("PFX creation failed: %w", err)
	}
	return pfx, password, nil
}

// ImportScript imports the PFX from the variables $pfxB64 and $pfxPw: certificate with key into
// LocalMachine\My, intermediate certificates into LocalMachine\CA. Self-signed roots are deliberately
// not made trusted. Afterwards the certificate is in $importedCert.
const ImportScript = `$ErrorActionPreference = "Stop"
$flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]'MachineKeySet,PersistKeySet'
$coll = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
$coll.Import([Convert]::FromBase64String($pfxB64), $pfxPw, $flags)
$importedCert = $null
$my = New-Object System.Security.Cryptography.X509Certificates.X509Store("My", "LocalMachine")
$ca = New-Object System.Security.Cryptography.X509Certificates.X509Store("CA", "LocalMachine")
$my.Open("ReadWrite"); $ca.Open("ReadWrite")
try {
    foreach ($c in $coll) {
        if ($c.HasPrivateKey) {
            if (-not $c.FriendlyName) {
                $cn = $c.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
                if ($cn) { $c.FriendlyName = "AutoCert - " + $cn }
            }
            $my.Add($c); $importedCert = $c
        } elseif ($c.Subject -ne $c.Issuer) {
            $ca.Add($c)
        }
    }
} finally {
    $my.Close(); $ca.Close()
}
if (-not $importedCert) { throw "The certificate package contains no private key." }
`

// ImportScriptWithOptions builds a custom PFX import snippet with optional friendly name and exportable key flag.
func ImportScriptWithOptions(friendlyName string, exportable bool) string {
	flags := "MachineKeySet,PersistKeySet"
	if exportable {
		flags = "MachineKeySet,PersistKeySet,Exportable"
	}
	fnAssign := `$cn = $c.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
                if ($cn) { $c.FriendlyName = "AutoCert - " + $cn }`
	if strings.TrimSpace(friendlyName) != "" {
		fnAssign = `$c.FriendlyName = ` + Quote(strings.TrimSpace(friendlyName))
	}
	return fmt.Sprintf(`$ErrorActionPreference = "Stop"
$flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]'%s'
$coll = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
$coll.Import([Convert]::FromBase64String($pfxB64), $pfxPw, $flags)
$importedCert = $null
$my = New-Object System.Security.Cryptography.X509Certificates.X509Store("My", "LocalMachine")
$ca = New-Object System.Security.Cryptography.X509Certificates.X509Store("CA", "LocalMachine")
$my.Open("ReadWrite"); $ca.Open("ReadWrite")
try {
    foreach ($c in $coll) {
        if ($c.HasPrivateKey) {
            %s
            $my.Add($c); $importedCert = $c
        } elseif ($c.Subject -ne $c.Issuer) {
            $ca.Add($c)
        }
    }
} finally {
    $my.Close(); $ca.Close()
}
if (-not $importedCert) { throw "The certificate package contains no private key." }
`, flags, fnAssign)
}

// GrantPrivateKeyReadACL grants read permission on $importedCert's CNG/CSP private key container to account.
func GrantPrivateKeyReadACL(account string) string {
	return fmt.Sprintf(`$acct = %s
$keyPath = $null
$rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($importedCert)
if ($rsa -and ($rsa -is [System.Security.Cryptography.RSACng])) {
    $keyPath = Join-Path $env:ProgramData ("Microsoft\Crypto\Keys\" + $rsa.Key.UniqueName)
} elseif ($rsa -and ($rsa -is [System.Security.Cryptography.RSACryptoServiceProvider])) {
    $keyPath = Join-Path $env:ProgramData ("Microsoft\Crypto\RSA\MachineKeys\" + $rsa.CspKeyContainerInfo.UniqueKeyContainerName)
}
if (-not $keyPath) {
    $ecdsa = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($importedCert)
    if ($ecdsa -and ($ecdsa -is [System.Security.Cryptography.ECDsaCng])) {
        $keyPath = Join-Path $env:ProgramData ("Microsoft\Crypto\Keys\" + $ecdsa.Key.UniqueName)
    }
}
if ($keyPath -and (Test-Path -LiteralPath $keyPath)) {
    icacls $keyPath /grant "${acct}:R" | Out-Null
}
`, Quote(account))
}

// IISBinding binds $importedCert to an exact HTTPS binding (with SNI if a host header is set).
func IISBinding(site, hostHeader string, port int) string {
	if strings.TrimSpace(site) == "" {
		site = "Default Web Site"
	}
	if port <= 0 || port > 65535 {
		port = 443
	}
	sslFlags := 0
	if strings.TrimSpace(hostHeader) != "" {
		sslFlags = 1
	}
	return fmt.Sprintf(`Import-Module WebAdministration
$site = %s; $hostHeader = %s; $port = %d
$binding = Get-WebBinding -Name $site -Protocol "https" -Port $port -ErrorAction SilentlyContinue | Where-Object { ($_.bindingInformation -split ':')[2] -eq $hostHeader } | Select-Object -First 1
if (-not $binding) {
    New-WebBinding -Name $site -Protocol "https" -Port $port -HostHeader $hostHeader -SslFlags %d | Out-Null
    $binding = Get-WebBinding -Name $site -Protocol "https" -Port $port -ErrorAction SilentlyContinue | Where-Object { ($_.bindingInformation -split ':')[2] -eq $hostHeader } | Select-Object -First 1
}
$binding.AddSslCertificate($importedCert.Thumbprint, "my")
`, Quote(site), Quote(hostHeader), port, sslFlags)
}

// RemoveReplaced deletes the previously deployed certificate and its key from LocalMachine\My once $importedCert took
// over. Only certificates AutoCert imported ("AutoCert - " friendly name) that no http.sys binding uses any more are
// removed; a failure is reported in the output but does not fail the deployment.
func RemoveReplaced(oldThumb string) string {
	oldThumb = strings.Map(func(r rune) rune {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') {
			return r
		}
		return -1
	}, oldThumb)
	if len(oldThumb) != 40 {
		return ""
	}
	return fmt.Sprintf(`try {
    $oldThumb = '%s'
    if ($oldThumb -ne $importedCert.Thumbprint) {
        $old = Get-Item -LiteralPath ("Cert:\LocalMachine\My\" + $oldThumb) -ErrorAction SilentlyContinue
        $bound = (netsh http show sslcert | Out-String) -match $oldThumb
        if ($old -and $old.FriendlyName -like 'AutoCert - *' -and -not $bound) {
            Remove-Item -LiteralPath $old.PSPath -DeleteKey
            Write-Output ("REMOVED_OLD:" + $oldThumb)
        }
    }
} catch { Write-Output ("REMOVE_OLD_FAILED:" + $_.Exception.Message) }
`, oldThumb)
}

// RDSRoles sets $importedCert for the given RDS roles; unknown roles are ignored.
func RDSRoles(roles []string, connectionBroker string) string {
	if len(roles) == 0 {
		roles = []string{"RDSessionHost"}
	}
	var b strings.Builder
	for _, role := range roles {
		switch role {
		case "RDSessionHost":
			b.WriteString(GrantPrivateKeyReadACL(`NT AUTHORITY\NETWORK SERVICE`))
			b.WriteString(`$ts = Get-CimInstance -Namespace "root/cimv2/TerminalServices" -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'"
Set-CimInstance -InputObject $ts -Property @{SSLCertificateSHA1Hash = $importedCert.Thumbprint}
`)
		case "RDGateway", "RDWebAccess", "RDPublishing", "RDRedirector":
			b.WriteString("Import-Module RemoteDesktop\n")
			if strings.TrimSpace(connectionBroker) != "" {
				fmt.Fprintf(&b, "Set-RDCertificate -Role %s -Thumbprint $importedCert.Thumbprint -ConnectionBroker %s -Force\n", role, Quote(connectionBroker))
			} else {
				fmt.Fprintf(&b, "Set-RDCertificate -Role %s -Thumbprint $importedCert.Thumbprint -Force\n", role)
			}
		}
	}
	return b.String()
}
