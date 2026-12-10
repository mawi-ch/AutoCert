package winps

import (
	"strings"
	"testing"
)

func TestQuote(t *testing.T) {
	cases := map[string]string{
		"Default Web Site": "'Default Web Site'",
		"a'b":              "'a''b'",
		"a’b":              "'a''b'",
		"x\r\n'; calc":     "'x''; calc'",
		"$env:TEMP":        "'$env:TEMP'",
	}
	for in, want := range cases {
		if got := Quote(in); got != want {
			t.Errorf("Quote(%q) = %s, erwartet %s", in, got, want)
		}
	}
}

func TestBindingScripts(t *testing.T) {
	iis := IISBinding("", "", 0)
	if !strings.Contains(iis, "'Default Web Site'") || !strings.Contains(iis, "$port = 443") || !strings.Contains(iis, "-SslFlags 0") {
		t.Errorf("IIS-Standardwerte fehlen:\n%s", iis)
	}
	if !strings.Contains(IISBinding("Site", "app.firma.ch", 8443), "-SslFlags 1") {
		t.Error("mit Host-Header muss SNI aktiv sein")
	}
	rds := RDSRoles([]string{"RDGateway", "Unbekannt'; evil"}, "cb'01")
	if strings.Contains(rds, "evil") || !strings.Contains(rds, "-ConnectionBroker 'cb''01'") {
		t.Errorf("RDS-Rollen nicht sauber:\n%s", rds)
	}
	if !strings.Contains(RDSRoles(nil, ""), "Win32_TSGeneralSetting") {
		t.Error("ohne Rollen gilt RDSessionHost")
	}
	if !strings.Contains(RDSRoles(nil, ""), "NETWORK SERVICE") {
		t.Error("RDSessionHost must grant private key read ACL to NETWORK SERVICE")
	}
	if strings.Contains(RDSRoles([]string{"RDGateway"}, ""), "-ConnectionBroker") {
		t.Error("empty connectionBroker must omit -ConnectionBroker flag")
	}
	if !strings.Contains(ImportScript, "finally") || !strings.Contains(ImportScript, "FriendlyName") {
		t.Error("ImportScript must close stores in finally block and set FriendlyName")
	}
	if !strings.Contains(iis, "bindingInformation") {
		t.Error("IISBinding must match bindingInformation hostheader strictly")
	}
}
