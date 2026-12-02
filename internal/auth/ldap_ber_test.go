package auth

import (
	"strings"
	"testing"
)

func TestBindPacketLongLengths(t *testing.T) {
	long := strings.Repeat("a", 300)
	p := buildLDAPSimpleBindPacket(1, "CN="+long, long)
	n, ok := ldapMessageLen(p)
	if !ok || n != len(p) {
		t.Fatalf("Länge inkonsistent: %d/%d ok=%v", n, len(p), ok)
	}
}

func TestIsLDAPBindSuccess(t *testing.T) {
	// SEQUENCE{ INTEGER 1, [APPLICATION 1]{ ENUMERATED 0, OCTET "", OCTET "" } }
	okResp := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}
	if !isLDAPBindSuccess(okResp, 1) {
		t.Fatal("Erfolg nicht erkannt")
	}
	badCode := append([]byte{}, okResp...)
	badCode[9] = 49 // invalidCredentials
	if isLDAPBindSuccess(badCode, 1) {
		t.Fatal("Fehlercode als Erfolg gewertet")
	}
	if isLDAPBindSuccess(okResp, 2) {
		t.Fatal("falsche messageID akzeptiert")
	}
	// Heuristik-Falle: Bytes 0a 01 00 irgendwo im Fehlertext
	trap := []byte{0x30, 0x10, 0x02, 0x01, 0x01, 0x61, 0x0b, 0x0a, 0x01, 0x31, 0x04, 0x00, 0x04, 0x04, 0x0a, 0x01, 0x00, 0x00}
	if isLDAPBindSuccess(trap, 1) {
		t.Fatal("Muster im Text darf kein Erfolg sein")
	}
}
