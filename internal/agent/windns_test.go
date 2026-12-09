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
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q:\n%s", want, s)
		}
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
