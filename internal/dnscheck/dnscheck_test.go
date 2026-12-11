package dnscheck

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

// fakeDNS answers CAA queries from a table (name -> "flags tag value" entries) via UDP.
func fakeDNS(t *testing.T, caa map[string][]string, txt map[string]string, ad bool) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			name, off, err := readName(q, 12)
			if err != nil {
				continue
			}
			qtype := binary.BigEndian.Uint16(q[off:])
			var answers [][]byte
			if qtype == typeCAA {
				for _, rec := range caa[name] {
					f := strings.SplitN(rec, " ", 3)
					flags := byte(0)
					if f[0] == "128" {
						flags = 128
					}
					rd := append([]byte{flags, byte(len(f[1]))}, f[1]...)
					rd = append(rd, f[2]...)
					a := []byte{0xc0, 12}
					a = binary.BigEndian.AppendUint16(a, typeCAA)
					a = append(a, 0, 1, 0, 0, 0, 60)
					a = binary.BigEndian.AppendUint16(a, uint16(len(rd)))
					answers = append(answers, append(a, rd...))
				}
			}
			if v, ok := txt[name]; ok && qtype == typeTXT {
				rd := append([]byte{byte(len(v))}, v...)
				a := []byte{0xc0, 12}
				a = binary.BigEndian.AppendUint16(a, typeTXT)
				a = append(a, 0, 1, 0, 0, 0, 60)
				a = binary.BigEndian.AppendUint16(a, uint16(len(rd)))
				answers = append(answers, append(a, rd...))
			}
			if qtype == typeSOA && name == "zone.test" { // like Docker: SOA only for the zone name itself, no authority
				rd := append([]byte{0, 0}, make([]byte, 20)...)
				a := []byte{0xc0, 12}
				a = binary.BigEndian.AppendUint16(a, typeSOA)
				a = append(a, 0, 1, 0, 0, 0, 60)
				a = binary.BigEndian.AppendUint16(a, uint16(len(rd)))
				answers = append(answers, append(a, rd...))
			}
			flags := uint16(0x8180)
			if ad {
				flags |= 0x20
			}
			resp := binary.BigEndian.AppendUint16(nil, binary.BigEndian.Uint16(q))
			resp = binary.BigEndian.AppendUint16(resp, flags)
			resp = append(resp, 0, 1)
			resp = binary.BigEndian.AppendUint16(resp, uint16(len(answers)))
			resp = append(resp, 0, 0, 0, 0)
			resp = append(resp, q[12:off+4]...)
			for _, a := range answers {
				resp = append(resp, a...)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestCAA(t *testing.T) {
	srv := fakeDNS(t, map[string][]string{
		"example.test":    {`0 issue letsencrypt.org`, `0 issuewild ;`, `0 iodef mailto:sec@example.test`},
		"methods.test":    {`0 issue letsencrypt.org; validationmethods=http-01`},
		"crit.test":       {`128 future x`},
		"multi.test":      {`0 issue pki.goog`, `0 issue letsencrypt.org; accounturi=https://x`},
		"only-iodef.test": {`0 iodef mailto:x@y`},
	}, map[string]string{"_acme-challenge.example.test": "token-123"}, true)
	ctx := context.Background()
	cases := []struct {
		name, issuer string
		status       Status
		code         string
	}{
		{"www.sub.example.test", "letsencrypt.org", OK, "caa_allowed"}, // tree climbing up to example.test
		{"www.example.test", "pki.goog", Fail, "caa_forbidden"},
		{"*.example.test", "letsencrypt.org", Fail, "caa_forbidden"}, // issuewild ";" verbietet Wildcards
		{"a.methods.test", "letsencrypt.org", Fail, "caa_method"},
		{"crit.test", "letsencrypt.org", Fail, "caa_critical"},
		{"multi.test", "letsencrypt.org", OK, "caa_allowed"},
		{"none.test", "letsencrypt.org", Warn, "caa_none"},
		{"only-iodef.test", "letsencrypt.org", Warn, "caa_none"},
		{"www.example.test", "", Warn, "caa_issuer_unknown"},
	}
	for _, c := range cases {
		r := CheckCAA(ctx, srv, c.name, c.issuer)
		if r.Status != c.status || r.Code != c.code {
			t.Errorf("%s/%s: erhalten %s/%s %v, erwartet %s/%s", c.name, c.issuer, r.Status, r.Code, r.Args, c.status, c.code)
		}
	}
	if r := CheckDNSSEC(ctx, srv, "example.test"); r.Status != OK {
		t.Errorf("AD-Bit nicht erkannt: %+v", r)
	}
	// Without resolvable name servers (no SOA/NS in the fake) the recursive server decides.
	if _, missing := TXTVisible(ctx, srv, "_acme-challenge.example.test", "token-123"); len(missing) != 0 {
		t.Errorf("TXT nicht erkannt: fehlend %v", missing)
	}
	if _, missing := TXTVisible(ctx, srv, "_acme-challenge.example.test", "anders"); len(missing) != 1 {
		t.Error("falscher TXT-Wert als sichtbar gemeldet")
	}
	if IssuerForDirectory("https://acme-staging-v02.api.letsencrypt.org/directory") != "letsencrypt.org" || IssuerForDirectory("https://pebble:14000/dir") != "" {
		t.Error("IssuerForDirectory")
	}
}

func TestZoneOfWithoutAuthoritySection(t *testing.T) {
	srv := fakeDNS(t, nil, nil, false)
	zone, err := zoneOf(context.Background(), srv, "_acme-challenge.www.zone.test")
	if err != nil || zone != "zone.test" {
		t.Fatalf("zoneOf = %q, %v; erwartet zone.test", zone, err)
	}
}

func TestDNSWireAndServfailAndCNAME(t *testing.T) {
	// Reject reserved label flag bits (0x40 / 0x80 non-pointer) and QR=0 reflected queries
	if _, _, err := readName([]byte{0x41, 'a', 0}, 0); err == nil {
		t.Fatal("expected reserved label flag 0x41 to fail")
	}
	if _, err := parseResponse([]byte{0x12, 0x34, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0}, 0x1234); err == nil {
		t.Fatal("expected QR=0 packet to be rejected")
	}

	// SERVFAIL server for CheckDNSSEC -> Fail
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			name, off, err := readName(q, 12)
			if err != nil {
				continue
			}
			qtype := binary.BigEndian.Uint16(q[off:])
			if name == "broken.dnssec" && qtype == typeSOA {
				resp := append([]byte(nil), q[:off+4]...)
				binary.BigEndian.PutUint16(resp[2:4], 0x8182) // QR=1, RCODE=2 (SERVFAIL)
				binary.BigEndian.PutUint16(resp[10:12], 0)
				_, _ = pc.WriteTo(resp, addr)
				continue
			}
			if name == "_acme-challenge.cname.test" && qtype == typeTXT {
				// Answer with CNAME -> target.auth.test
				targetWire, _ := encodeName("target.auth.test")
				a := []byte{0xc0, 12}
				a = binary.BigEndian.AppendUint16(a, typeCNAME)
				a = append(a, 0, 1, 0, 0, 0, 60)
				a = binary.BigEndian.AppendUint16(a, uint16(len(targetWire)))
				a = append(a, targetWire...)
				resp := binary.BigEndian.AppendUint16(nil, binary.BigEndian.Uint16(q))
				resp = binary.BigEndian.AppendUint16(resp, 0x8180)
				resp = append(resp, 0, 1, 0, 1, 0, 0, 0, 0)
				resp = append(resp, q[12:off+4]...)
				resp = append(resp, a...)
				_, _ = pc.WriteTo(resp, addr)
				continue
			}
			if name == "target.auth.test" && qtype == typeTXT {
				val := "cname-token-ok"
				rd := append([]byte{byte(len(val))}, val...)
				a := []byte{0xc0, 12}
				a = binary.BigEndian.AppendUint16(a, typeTXT)
				a = append(a, 0, 1, 0, 0, 0, 60)
				a = binary.BigEndian.AppendUint16(a, uint16(len(rd)))
				a = append(a, rd...)
				resp := binary.BigEndian.AppendUint16(nil, binary.BigEndian.Uint16(q))
				resp = binary.BigEndian.AppendUint16(resp, 0x8180)
				resp = append(resp, 0, 1, 0, 1, 0, 0, 0, 0)
				resp = append(resp, q[12:off+4]...)
				resp = append(resp, a...)
				_, _ = pc.WriteTo(resp, addr)
				continue
			}
			resp := binary.BigEndian.AppendUint16(nil, binary.BigEndian.Uint16(q))
			resp = binary.BigEndian.AppendUint16(resp, 0x8183)
			resp = append(resp, 0, 1, 0, 0, 0, 0, 0, 0)
			resp = append(resp, q[12:off+4]...)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	ctx := context.Background()
	if res := CheckDNSSEC(ctx, pc.LocalAddr().String(), "broken.dnssec"); res.Status != Fail || res.Code != "dnssec_servfail" {
		t.Fatalf("expected Fail/dnssec_servfail, got %+v", res)
	}
	if _, missing := TXTVisible(ctx, pc.LocalAddr().String(), "_acme-challenge.cname.test", "cname-token-ok"); len(missing) != 0 {
		t.Fatalf("expected CNAME chain TXT to resolve, missing=%v", missing)
	}
}

func TestCAAAccountURIAndServfailBlocking(t *testing.T) {
	srv := fakeDNS(t, map[string][]string{
		"acct.test": {`0 issue letsencrypt.org; accounturi=https://acme.example/acct/123`},
	}, nil, true)
	ctx := context.Background()
	if r := CheckCAAManyWithAccount(ctx, srv, "www.acct.test", []string{"letsencrypt.org"}, "https://acme.example/acct/123"); r.Status != OK {
		t.Fatalf("expected matching accounturi to pass, got %+v", r)
	}
	if r := CheckCAAManyWithAccount(ctx, srv, "www.acct.test", []string{"letsencrypt.org"}, "https://acme.example/acct/other"); r.Status != Fail || r.Code != "caa_accounturi" {
		t.Fatalf("expected mismatched accounturi to fail with caa_accounturi, got %+v", r)
	}

	// SERVFAIL on CAA lookup must block issuance via ForbiddenAnyWithAccount
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			_, off, nErr := readName(buf[:n], 12)
			if nErr != nil {
				continue
			}
			resp := append([]byte(nil), buf[:off+4]...)
			binary.BigEndian.PutUint16(resp[2:4], 0x8182)
			binary.BigEndian.PutUint16(resp[10:12], 0)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	if bad := ForbiddenAnyWithAccount(ctx, pc.LocalAddr().String(), []string{"letsencrypt.org"}, []string{"broken.example"}, ""); bad == nil || bad.Code != "caa_lookup_failed" {
		t.Fatalf("expected CAA SERVFAIL to block issuance, got %+v", bad)
	}
}
