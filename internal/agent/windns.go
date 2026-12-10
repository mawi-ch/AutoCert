package agent

import (
	"context"
	"errors"
	"net"
	"regexp"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/deploy/winps"
)

// DNSTXTRequest sets (present) or removes (cleanup) a TXT record on a Windows DNS server. The agent runs it
// with the DnsServer PowerShell module; Server empty means the local DNS server.
type DNSTXTRequest struct {
	Action string `json:"action"`
	Zone   string `json:"zone"`
	Name   string `json:"name"` // relative to the zone, e.g. _acme-challenge.www
	Value  string `json:"value"`
	Server string `json:"server,omitempty"`
}

var (
	dnsHostRe  = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	dnsLabelRe = regexp.MustCompile(`^(?i)[a-z0-9_]([a-z0-9_-]{0,62})?(\.[a-z0-9_]([a-z0-9_-]{0,62})?)*$`)
	txtValueRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`) // ACME key authorization digests (base64url)
)

// Script validates the request and builds the PowerShell script.
func (q DNSTXTRequest) Script() (string, error) {
	q.Zone = strings.TrimSuffix(q.Zone, ".")
	switch {
	case q.Action != "present" && q.Action != "cleanup":
		return "", errors.New("dns_txt: action must be present or cleanup")
	case len(q.Zone) > 253 || !dnsHostRe.MatchString(q.Zone):
		return "", errors.New("dns_txt: invalid zone")
	case len(q.Name) > 253 || !(q.Name == "@" || dnsLabelRe.MatchString(q.Name)):
		return "", errors.New("dns_txt: invalid record name")
	case !txtValueRe.MatchString(q.Value):
		return "", errors.New("dns_txt: invalid TXT value")
	case q.Server != "" && net.ParseIP(strings.Trim(q.Server, "[]")) == nil && (len(q.Server) > 253 || !dnsHostRe.MatchString(q.Server)):
		return "", errors.New("dns_txt: invalid DNS server")
	}
	var b strings.Builder
	b.WriteString("$ErrorActionPreference = 'Stop'\n")
	b.WriteString("Import-Module DnsServer\n")
	b.WriteString("$c = @{}\n")
	if q.Server != "" {
		b.WriteString("$c.ComputerName = " + winps.Quote(strings.Trim(q.Server, "[]")) + "\n")
	}
	b.WriteString("$zone = " + winps.Quote(q.Zone) + "\n$name = " + winps.Quote(q.Name) + "\n$value = " + winps.Quote(q.Value) + "\n")
	b.WriteString("try { $records = @(Get-DnsServerResourceRecord @c -ZoneName $zone -Name $name -RRType Txt) } catch { if ($_.Exception.Message -match 'not found|nicht gefunden|ResourceRecordNotFound') { $records = @() } else { throw } }\n")
	b.WriteString("$found = @($records | Where-Object { $_.RecordData.DescriptiveText -eq $value })\n")
	if q.Action == "present" {
		b.WriteString("if ($found.Count -eq 0) { Add-DnsServerResourceRecord @c -ZoneName $zone -Name $name -Txt -DescriptiveText $value -TimeToLive ([TimeSpan]::FromSeconds(60)) }\n")
		b.WriteString("'TXT set: ' + $name + '.' + $zone\n")
	} else {
		b.WriteString("$found | ForEach-Object { Remove-DnsServerResourceRecord @c -ZoneName $zone -InputObject $_ -Force }\n")
		b.WriteString("'TXT removed: ' + $name + '.' + $zone + ' (' + $found.Count + ')'\n")
	}
	return b.String(), nil
}

// Run executes the request on the agent (Windows only).
func (q DNSTXTRequest) Run(ctx context.Context) (string, error) {
	script, err := q.Script()
	if err != nil {
		return "", err
	}
	return runPowerShell(ctx, script)
}
