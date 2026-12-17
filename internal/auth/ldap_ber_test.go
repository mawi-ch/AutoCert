package auth

import (
	"encoding/asn1"
	"net"
	"strings"
	"testing"
)

func TestBindPacketLongLengths(t *testing.T) {
	long := strings.Repeat("a", 300)
	p := buildLDAPSimpleBindPacket(1, "CN="+long, long)
	if rest, err := asn1.Unmarshal(p, &asn1.RawValue{}); err != nil || len(rest) != 0 {
		t.Fatalf("inconsistent BER length: %v, %d trailing bytes", err, len(rest))
	}
}

func TestIsLDAPBindSuccess(t *testing.T) {
	// SEQUENCE{ INTEGER 1, [APPLICATION 1]{ ENUMERATED 0, OCTET "", OCTET "" } }
	okResp := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}
	if !isLDAPBindSuccess(okResp, 1) {
		t.Fatal("success not detected")
	}
	badCode := append([]byte{}, okResp...)
	badCode[9] = 49 // invalidCredentials
	if isLDAPBindSuccess(badCode, 1) {
		t.Fatal("error code counted as success")
	}
	if isLDAPBindSuccess(okResp, 2) {
		t.Fatal("wrong messageID accepted")
	}
	// heuristic trap: bytes 0a 01 00 somewhere in the error text
	trap := []byte{0x30, 0x10, 0x02, 0x01, 0x01, 0x61, 0x0b, 0x0a, 0x01, 0x31, 0x04, 0x00, 0x04, 0x04, 0x0a, 0x01, 0x00, 0x00}
	if isLDAPBindSuccess(trap, 1) {
		t.Fatal("pattern in the text must not count as success")
	}
}

func buildTestLDAPSearchEntry(msgID int, dn, attr, val string) []byte {
	idBytes, _ := asn1.Marshal(msgID)
	valSet := berTLV(0x31, berTLV(0x04, []byte(val)))
	partialAttr := berTLV(0x30, append(berTLV(0x04, []byte(attr)), valSet...))
	attrList := berTLV(0x30, partialAttr)
	entryBody := append(berTLV(0x04, []byte(dn)), attrList...)
	return berTLV(0x30, append(idBytes, berTLV(0x64, entryBody)...))
}

func TestReadLDAPSearchResponseRejectsMultipleEntries(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		_, _ = c2.Write(buildTestLDAPSearchEntry(3, "CN=Alice", "userPrincipalName", "alice@corp.intern"))
		_, _ = c2.Write(buildTestLDAPSearchEntry(3, "CN=Mallory", "userPrincipalName", "mallory@corp.intern"))
	}()

	if _, entries, err := readLDAPSearchResponse(c1, 3); err == nil || entries < 2 {
		t.Fatalf("expected multi-entry ambiguity error, got entries=%d err=%v", entries, err)
	}
}
