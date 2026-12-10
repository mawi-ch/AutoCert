package agent

import (
	"strings"
	"testing"
)

func TestDNSTXTScript(t *testing.T) {
	s, err := DNSTXTRequest{Action: "present", Zone: "corp.example.ch.", Name: "_acme-challenge.www", Value: "abc_DEF-123", Server: "dc01.corp.example.ch"}.Script()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"$c.ComputerName = 'dc01.corp.example.ch'", "$zone = 'corp.example.ch'", "Add-DnsServerResourceRecord @c", "$value = 'abc_DEF-123'"} {
		if strings.Contains(s, want) == false {
			t.Errorf("script lacks %q:\n%s", want, s)
		}
	}
	// IPv6 DNS server address must be allowed
	if s6, err := (DNSTXTRequest{Action: "cleanup", Zone: "corp.example.ch", Name: "_acme-challenge", Value: "x", Server: "fd00::53"}).Script(); err != nil || !strings.Contains(s6, "$c.ComputerName = 'fd00::53'") || strings.Contains(s6, "ErrorAction SilentlyContinue") {
		t.Errorf("expected IPv6 support and non-silent cleanup error handling: err=%v\n%s", err, s6)
	}
	if s, _ := (DNSTXTRequest{Action: "cleanup", Zone: "corp.example.ch", Name: "_acme-challenge", Value: "x"}).Script(); !strings.Contains(s, "Remove-DnsServerResourceRecord") || strings.Contains(s, "ComputerName") {
		t.Errorf("cleanup script wrong:\n%s", s)
	}
	for _, bad := range []DNSTXTRequest{
		{Action: "present", Zone: "corp.example.ch'; rm", Name: "_acme-challenge", Value: "x"},
		{Action: "present", Zone: "corp.example.ch", Name: "_acme-challenge'$(x)", Value: "x"},
		{Action: "present", Zone: "corp.example.ch", Name: "_acme-challenge", Value: "a b"},
		{Action: "present", Zone: "corp.example.ch", Name: "_acme-challenge", Value: "x", Server: "dc01;calc"},
		{Action: "delete", Zone: "corp.example.ch", Name: "_acme-challenge", Value: "x"},
	} {
		if _, err := bad.Script(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
