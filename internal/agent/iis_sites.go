package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// IISBinding is one HTTPS binding of an IIS site, as offered when creating an agent_windows_iis target.
type IISBinding struct {
	Site string `json:"site"`
	IP   string `json:"ip,omitempty"` // empty means all addresses (*)
	Port int    `json:"port"`
	Host string `json:"host,omitempty"` // host header / SNI name; empty means no host header
	SNI  bool   `json:"sni"`
}

// iisSitesScript lists every site with its raw bindings; a site without an HTTPS binding is listed with port 0.
const iisSitesScript = `$ErrorActionPreference = 'Stop'
Import-Module WebAdministration
$out = @(Get-ChildItem IIS:\Sites | ForEach-Object {
  $name = $_.Name
  $b = @($_.Bindings.Collection | Where-Object { $_.protocol -eq 'https' })
  if ($b.Count -eq 0) { [pscustomobject]@{ site = $name; info = ''; flags = 0 } }
  $b | ForEach-Object { [pscustomobject]@{ site = $name; info = [string]$_.bindingInformation; flags = [int]$_.sslFlags } }
})
ConvertTo-Json -InputObject $out -Compress
`

// maxIISBindings keeps the answer below the 32 KiB the server stores for an iis_sites acknowledgement.
const maxIISBindings = 200

// ListIISSites returns the HTTPS bindings of all IIS sites on this machine (Windows only).
func ListIISSites(ctx context.Context) ([]IISBinding, error) {
	out, err := runPowerShell(ctx, iisSitesScript)
	if err != nil {
		return nil, err
	}
	return parseIISSites(out)
}

// parseIISSites turns the script output into bindings. bindingInformation is "ip:port:host"; the IP may be "*" or an
// IPv6 address in brackets. sslFlags bit 1 is SNI.
func parseIISSites(out string) ([]IISBinding, error) {
	var raw []struct {
		Site  string `json:"site"`
		Info  string `json:"info"`
		Flags int    `json:"flags"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &raw); err != nil {
		return nil, fmt.Errorf("iis_sites: unreadable output: %w", err)
	}
	if len(raw) > maxIISBindings {
		raw = raw[:maxIISBindings]
	}
	list := make([]IISBinding, 0, len(raw))
	for _, r := range raw {
		b := IISBinding{Site: r.Site, SNI: r.Flags&1 != 0}
		if r.Info != "" {
			i := strings.LastIndex(r.Info, ":")
			hostPart, ipPort := r.Info[i+1:], r.Info[:max(i, 0)]
			ip, port, err := net.SplitHostPort(ipPort)
			if i < 0 || err != nil {
				return nil, fmt.Errorf("iis_sites: invalid binding %q of site %q", r.Info, r.Site)
			}
			if b.Port, err = strconv.Atoi(port); err != nil || b.Port < 1 || b.Port > 65535 {
				return nil, fmt.Errorf("iis_sites: invalid port in binding %q", r.Info)
			}
			if ip != "*" {
				b.IP = ip
			}
			b.Host = hostPart
		}
		list = append(list, b)
	}
	return list, nil
}
