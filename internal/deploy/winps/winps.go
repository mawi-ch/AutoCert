// Package winps erzeugt die PowerShell-Bausteine, mit denen Agent (lokal) und WinRM-Connector (entfernt)
// ein Zertifikat in Windows importieren und an IIS bzw. RDS binden – beide nutzen dieselben Skripte.
// Alle Skripte laufen auch unter Windows PowerShell 5.1 (.NET Framework), nicht nur unter pwsh.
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

// Quote liefert s als PowerShell-String in einfachen Anführungszeichen (keine Variablen-Auflösung).
// Steuerzeichen werden entfernt, damit ein Wert keine neue Befehlszeile beginnen kann.
func Quote(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	// Auch typografische Anführungszeichen beenden in PowerShell einen String.
	r := strings.NewReplacer("'", "''", "‘", "''", "’", "''", "‚", "''", "‛", "''")
	return "'" + r.Replace(s) + "'"
}

// PFX packt Zertifikat, Kette und Schlüssel mit einem zufälligen Einmalpasswort.
// 3DES/SHA1 statt AES, weil Windows Server 2016 und älter AES-geschützte PFX nicht importieren;
// das Passwort schützt die Datei nur auf dem Transportweg und lebt nur für diesen Import.
func PFX(certPEM, chainPEM, keyPEM string) (pfx []byte, password string, err error) {
	leaf, err := pki.ParseCertPEM(certPEM)
	if err != nil {
		return nil, "", fmt.Errorf("ungültiges Zertifikat: %w", err)
	}
	key, err := pki.ParsePrivateKeyPEM([]byte(keyPEM))
	if err != nil {
		return nil, "", fmt.Errorf("ungültiger privater Schlüssel: %w", err)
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
	pfx, err = pkcs12.LegacyDES.Encode(key, leaf, cas, password)
	if err != nil {
		return nil, "", fmt.Errorf("PFX-Erzeugung fehlgeschlagen: %w", err)
	}
	return pfx, password, nil
}

// ImportScript importiert das PFX aus den Variablen $pfxB64 und $pfxPw: Zertifikat mit Schlüssel nach
// LocalMachine\My, Zwischenzertifikate nach LocalMachine\CA. Selbstsignierte Wurzeln werden bewusst
// nicht vertrauenswürdig gemacht. Danach steht das Zertifikat in $importedCert.
const ImportScript = `$ErrorActionPreference = "Stop"
$flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]'MachineKeySet,PersistKeySet'
$coll = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
$coll.Import([Convert]::FromBase64String($pfxB64), $pfxPw, $flags)
$importedCert = $null
$my = New-Object System.Security.Cryptography.X509Certificates.X509Store("My", "LocalMachine")
$ca = New-Object System.Security.Cryptography.X509Certificates.X509Store("CA", "LocalMachine")
$my.Open("ReadWrite"); $ca.Open("ReadWrite")
foreach ($c in $coll) {
    if ($c.HasPrivateKey) { $my.Add($c); $importedCert = $c }
    elseif ($c.Subject -ne $c.Issuer) { $ca.Add($c) }
}
$my.Close(); $ca.Close()
if (-not $importedCert) { throw "Das Zertifikatspaket enthält keinen privaten Schlüssel." }
`

// IISBinding bindet $importedCert an eine HTTPS-Bindung (mit SNI, wenn ein Host-Header gesetzt ist).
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
$binding = Get-WebBinding -Name $site -Protocol "https" -Port $port -HostHeader $hostHeader -ErrorAction SilentlyContinue
if (-not $binding) {
    New-WebBinding -Name $site -Protocol "https" -Port $port -HostHeader $hostHeader -SslFlags %d | Out-Null
    $binding = Get-WebBinding -Name $site -Protocol "https" -Port $port -HostHeader $hostHeader
}
$binding.AddSslCertificate($importedCert.Thumbprint, "my")
`, Quote(site), Quote(hostHeader), port, sslFlags)
}

// RDSRoles setzt $importedCert für die genannten RDS-Rollen; unbekannte Rollen werden ignoriert.
func RDSRoles(roles []string, connectionBroker string) string {
	if len(roles) == 0 {
		roles = []string{"RDSessionHost"}
	}
	var b strings.Builder
	for _, role := range roles {
		switch role {
		case "RDSessionHost":
			b.WriteString(`$ts = Get-CimInstance -Namespace "root/cimv2/TerminalServices" -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'"
Set-CimInstance -InputObject $ts -Property @{SSLCertificateSHA1Hash = $importedCert.Thumbprint}
`)
		case "RDGateway", "RDWebAccess", "RDPublishing", "RDRedirector":
			fmt.Fprintf(&b, `Import-Module RemoteDesktop
Set-RDCertificate -Role %s -Thumbprint $importedCert.Thumbprint -ConnectionBroker %s -Force
`, role, Quote(connectionBroker))
		}
	}
	return b.String()
}
