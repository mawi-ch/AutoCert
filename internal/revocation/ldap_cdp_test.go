package revocation

import (
	"bytes"
	"encoding/asn1"
	"net"
	"strings"
	"testing"
)

// ldapResponse builds an LDAPMessage with a result (resultCode, matchedDN "", diagnosticMessage).
func ldapResponse(msgID, appTag, code int, diag string) []byte {
	id, _ := asn1.Marshal(msgID)
	c, _ := asn1.Marshal(asn1.Enumerated(code))
	m, _ := asn1.Marshal([]byte(""))
	d, _ := asn1.Marshal([]byte(diag))
	op := append([]byte{byte(0x60 | appTag)}, encodeBERLengthAndBody(append(append(c, m...), d...))...)
	return append([]byte{0x30}, encodeBERLengthAndBody(append(id, op...))...)
}

func runFakeLDAP(t *testing.T, responses ...[]byte) (net.Conn, chan [][]byte) {
	t.Helper()
	client, server := net.Pipe()
	got := make(chan [][]byte, 1)
	go func() {
		defer server.Close()
		var reqs [][]byte
		for _, resp := range responses {
			req, err := readBERElement(server)
			if err != nil {
				break
			}
			reqs = append(reqs, req)
			_, _ = server.Write(resp)
		}
		got <- reqs
	}()
	return client, got
}

func TestLDAPBindAndModifyCRL(t *testing.T) {
	client, got := runFakeLDAP(t, ldapResponse(1, 1, 0, ""), ldapResponse(2, 7, 0, ""))
	crl := bytes.Repeat([]byte{0xAB}, 300)
	if err := ldapBindAndModifyCRL(client, "CN=svc,DC=example,DC=ch", "pw-1", "CN=CDP,DC=example,DC=ch", crl); err != nil {
		t.Fatal(err)
	}
	client.Close()
	reqs := <-got
	if len(reqs) != 2 || !bytes.Contains(reqs[0], []byte("CN=svc,DC=example,DC=ch")) || !bytes.Contains(reqs[0], []byte("pw-1")) ||
		!bytes.Contains(reqs[1], crl) || !bytes.Contains(reqs[1], []byte("certificateRevocationList;binary")) {
		t.Fatalf("unexpected requests: %x", reqs)
	}
}

func TestLDAPBindFailureStopsBeforeModify(t *testing.T) {
	client, got := runFakeLDAP(t, ldapResponse(1, 1, 49, "80090308: LdapErr: invalid credentials"))
	err := ldapBindAndModifyCRL(client, "CN=svc", "wrong", "CN=CDP", []byte{1})
	if err == nil || !strings.Contains(err.Error(), "bind failed") || !strings.Contains(err.Error(), "49") {
		t.Fatalf("want bind error, got %v", err)
	}
	client.Close()
	if reqs := <-got; len(reqs) != 1 {
		t.Fatalf("modify sent after failed bind: %d requests", len(reqs))
	}
}

func TestLDAPModifyFailureReported(t *testing.T) {
	client, _ := runFakeLDAP(t, ldapResponse(1, 1, 0, ""), ldapResponse(2, 7, 50, "insufficient access"))
	if err := ldapBindAndModifyCRL(client, "CN=svc", "pw", "CN=CDP", []byte{1}); err == nil || !strings.Contains(err.Error(), "insufficient access") {
		t.Fatalf("want modify error, got %v", err)
	}
}
