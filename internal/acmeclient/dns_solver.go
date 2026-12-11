package acmeclient

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/modules"
	"github.com/mawi-ch/AutoCert/internal/netguard"
)

// DNSChallengeSolver defines the modular interface for all DNS-01 providers.
type DNSChallengeSolver interface {
	PresentTXT(ctx context.Context, fqdn, txtValue string) error
	CleanUpTXT(ctx context.Context, fqdn, txtValue string) error
}

// ResolveChallengeRecordName computes the effective DNS TXT name for DNS-01.
// If challengeAliasDomain is set (CNAME delegation), AutoCert writes only to the
// isolated challenge zone and needs NO write access to the production main zone.
func ResolveChallengeRecordName(domain, challengeAliasDomain string) string {
	base := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(domain)), "*.")
	base = strings.TrimSuffix(base, ".")
	alias := strings.Trim(strings.ToLower(strings.TrimSpace(challengeAliasDomain)), ".")
	if alias == "" {
		return "_acme-challenge." + base
	}
	// Example: domain="*.example.org", alias="acme-auth.example.com"
	// The customer sets a CNAME once: _acme-challenge.example.org -> _acme-challenge.example.org.acme-auth.example.com
	return fmt.Sprintf("_acme-challenge.%s.%s", base, alias)
}

// NewSolver creates the matching DNS-01 driver from the provider code and the decrypted credentials.
func NewSolver(providerCode string, credentialsJSON []byte) (DNSChallengeSolver, error) {
	switch strings.ToLower(strings.TrimSpace(providerCode)) {
	case "rfc2136":
		var r rfc2136Solver
		if err := json.Unmarshal(credentialsJSON, &r); err != nil || r.Nameserver == "" || r.Zone == "" {
			return nil, errors.New("rfc2136 requires nameserver, zone, tsig_key_name and tsig_secret_hex")
		}
		if _, _, err := net.SplitHostPort(r.Nameserver); err != nil {
			r.Nameserver = net.JoinHostPort(strings.Trim(r.Nameserver, "[]"), "53")
		}
		hasKey := strings.TrimSpace(r.TSIGKeyName) != ""
		hasSec := strings.TrimSpace(r.TSIGSecretHex) != ""
		if (!hasKey || !hasSec) && !r.AllowUnsigned {
			return nil, errors.New("rfc2136 requires TSIG key/secret unless allow_unsigned is explicitly enabled")
		}
		if hasSec {
			if _, err := decodeTSIGSecret(r.TSIGSecretHex); err != nil {
				return nil, fmt.Errorf("rfc2136 TSIG secret invalid: %w", err)
			}
		}
		return &r, nil
	case "agent_windows_dns":
		var a agentDNSSolver
		if err := json.Unmarshal(credentialsJSON, &a); err != nil || a.AgentID == "" || a.Zone == "" {
			return nil, errors.New("agent_windows_dns requires agent_id and zone")
		}
		return &a, nil
	case "webhook":
		var w webhookDNSSolver
		if err := json.Unmarshal(credentialsJSON, &w); err != nil || w.PresentURL == "" || w.CleanupURL == "" {
			return nil, errors.New("webhook requires present_url and cleanup_url")
		}
		for _, rawURL := range []string{w.PresentURL, w.CleanupURL} {
			u, uErr := url.Parse(strings.TrimSpace(rawURL))
			if uErr != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
				return nil, errors.New("webhook present_url and cleanup_url must use https://")
			}
		}
		return &w, nil
	default:
		if id, ok := modules.IDFromCode(strings.TrimSpace(providerCode)); ok {
			return newModuleSolver(id, credentialsJSON)
		}
		return nil, fmt.Errorf("unsupported DNS-01 provider: %s", providerCode)
	}
}

// --- RFC 2136 dynamic DNS update solver (with TSIG HMAC-SHA256) ---
type rfc2136Solver struct {
	Nameserver    string `json:"nameserver"` // z. B. ns1.intern.firma.ch:53
	Zone          string `json:"zone"`
	TSIGKeyName   string `json:"tsig_key_name"`
	TSIGSecretHex string `json:"tsig_secret_hex"`
	AllowUnsigned bool   `json:"allow_unsigned,omitempty"`
}

func (r *rfc2136Solver) PresentTXT(ctx context.Context, fqdn, txtValue string) error {
	return r.sendDNSUpdate(ctx, fqdn, txtValue, false)
}

func (r *rfc2136Solver) CleanUpTXT(ctx context.Context, fqdn, txtValue string) error {
	return r.sendDNSUpdate(ctx, fqdn, txtValue, true)
}

func (r *rfc2136Solver) sendDNSUpdate(ctx context.Context, fqdn, txtValue string, remove bool) error {
	target := strings.TrimSpace(r.Nameserver)
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(strings.Trim(target, "[]"), "53")
	}
	pkt, reqMAC, err := buildRFC2136Packet(r.Zone, fqdn, txtValue, remove, r.TSIGKeyName, r.TSIGSecretHex)
	if err != nil {
		return err
	}
	dialer := netguard.Dialer(10*time.Second, netguard.Options{BlockLoopback: true})
	var resp []byte
	if len(pkt) <= 512 {
		resp, err = sendUDPUpdate(ctx, dialer, target, pkt)
		if err != nil {
			return err
		}
		// TC bit (0x0200) -> retry over TCP per RFC 1035 / RFC 2136.
		if len(resp) >= 4 && binary.BigEndian.Uint16(resp[2:4])&0x0200 != 0 {
			resp, err = sendTCPUpdate(ctx, dialer, target, pkt)
			if err != nil {
				return err
			}
		}
	} else {
		resp, err = sendTCPUpdate(ctx, dialer, target, pkt)
		if err != nil {
			return err
		}
	}
	if len(resp) < 12 {
		return errors.New("rfc2136 response too short")
	}
	if resp[0] != pkt[0] || resp[1] != pkt[1] {
		return errors.New("rfc2136 response ID mismatch")
	}
	if resp[2]&0x80 == 0 {
		return errors.New("rfc2136 response missing QR=1 bit")
	}
	if reqMAC != nil {
		if err := verifyTSIGResponse(resp, reqMAC, r.TSIGKeyName, r.TSIGSecretHex, pkt[0:2], time.Now()); err != nil {
			return fmt.Errorf("rfc2136 TSIG verification failed: %w", err)
		}
	}
	rcode := resp[3] & 0x0f
	if rcode != 0 {
		return fmt.Errorf("rfc2136 DNS server rejected UPDATE (RCODE=%d)", rcode)
	}
	return nil
}

func sendUDPUpdate(ctx context.Context, dialer *net.Dialer, target string, pkt []byte) ([]byte, error) {
	conn, err := dialer.DialContext(ctx, "udp", target)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n < 12 {
		return nil, fmt.Errorf("rfc2136 response invalid: %w", err)
	}
	return buf[:n], nil
}

func sendTCPUpdate(ctx context.Context, dialer *net.Dialer, target string, pkt []byte) ([]byte, error) {
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	var framed []byte
	framed = binary.BigEndian.AppendUint16(framed, uint16(len(pkt)))
	framed = append(framed, pkt...)
	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("rfc2136 TCP length read failed: %w", err)
	}
	resp := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, fmt.Errorf("rfc2136 TCP body read failed: %w", err)
	}
	return resp, nil
}

func decodeTSIGSecret(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty TSIG secret")
	}
	if len(s)%2 == 0 {
		if b, err := hex.DecodeString(s); err == nil && len(b) > 0 {
			return b, nil
		}
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) > 0 {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil && len(b) > 0 {
		return b, nil
	}
	return nil, errors.New("invalid TSIG secret: expected hex or base64")
}

func encodeTXTRData(txt string) []byte {
	b := []byte(txt)
	if len(b) == 0 {
		return []byte{0}
	}
	var out []byte
	for len(b) > 0 {
		chunk := len(b)
		if chunk > 255 {
			chunk = 255
		}
		out = append(out, byte(chunk))
		out = append(out, b[:chunk]...)
		b = b[chunk:]
	}
	return out
}

func buildRFC2136Packet(zone, fqdn, txt string, remove bool, tsigName, tsigSecret string) ([]byte, []byte, error) {
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, nil, err
	}
	txID := binary.BigEndian.Uint16(idBytes[:])
	zoneWire, err := encodeDNSNameChecked(zone)
	if err != nil {
		return nil, nil, fmt.Errorf("rfc2136 zone invalid: %w", err)
	}
	fqdnWire, err := encodeDNSNameChecked(fqdn)
	if err != nil {
		return nil, nil, fmt.Errorf("rfc2136 fqdn invalid: %w", err)
	}

	var buf bytes.Buffer
	// Header: random ID, Flags=0x2800 (Opcode=5 UPDATE), ZOCOUNT=1, PRCOUNT=0, UPCOUNT=1, ADCOUNT=0
	_ = binary.Write(&buf, binary.BigEndian, txID)
	_ = binary.Write(&buf, binary.BigEndian, uint16(0x2800))
	_ = binary.Write(&buf, binary.BigEndian, uint16(1))
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))
	_ = binary.Write(&buf, binary.BigEndian, uint16(1))
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))

	// Zone Section: QNAME=zone, ZTYPE=SOA(6), ZCLASS=IN(1)
	buf.Write(zoneWire)
	_ = binary.Write(&buf, binary.BigEndian, uint16(6))
	_ = binary.Write(&buf, binary.BigEndian, uint16(1))

	// Update Section: NAME=fqdn, TYPE=TXT(16)
	buf.Write(fqdnWire)
	_ = binary.Write(&buf, binary.BigEndian, uint16(16))
	if remove {
		_ = binary.Write(&buf, binary.BigEndian, uint16(254)) // CLASS NONE
		_ = binary.Write(&buf, binary.BigEndian, uint32(0))
	} else {
		_ = binary.Write(&buf, binary.BigEndian, uint16(1)) // CLASS IN
		_ = binary.Write(&buf, binary.BigEndian, uint32(60))
	}
	rdata := encodeTXTRData(txt)
	_ = binary.Write(&buf, binary.BigEndian, uint16(len(rdata)))
	buf.Write(rdata)

	if strings.TrimSpace(tsigName) != "" && strings.TrimSpace(tsigSecret) != "" {
		return appendTSIG(buf.Bytes(), tsigName, tsigSecret, time.Now())
	}
	return buf.Bytes(), nil, nil
}

// appendTSIG signs the message per RFC 8945 (hmac-sha256): MAC over the message without TSIG (ARCOUNT 0)
// plus the TSIG variables, then the TSIG RR is appended and ARCOUNT set to 1.
func appendTSIG(msg []byte, keyName, secretRaw string, now time.Time) ([]byte, []byte, error) {
	secret, err := decodeTSIGSecret(secretRaw)
	if err != nil {
		return nil, nil, err
	}
	name, err := encodeDNSNameChecked(strings.ToLower(keyName))
	if err != nil {
		return nil, nil, err
	}
	alg, _ := encodeDNSNameChecked("hmac-sha256")
	signed := uint64(now.Unix())
	timeFudge := []byte{byte(signed >> 40), byte(signed >> 32), byte(signed >> 24), byte(signed >> 16), byte(signed >> 8), byte(signed), 0x01, 0x2c} // Fudge 300 s

	unsigned := append([]byte{}, msg...)
	unsigned[10], unsigned[11] = 0, 0
	mac := hmac.New(sha256.New, secret)
	mac.Write(unsigned)
	mac.Write(name)
	mac.Write([]byte{0x00, 0xff, 0, 0, 0, 0}) // CLASS ANY, TTL 0
	mac.Write(alg)
	mac.Write(timeFudge)
	mac.Write([]byte{0, 0, 0, 0}) // Error 0, Other Len 0
	sum := mac.Sum(nil)

	var rdata bytes.Buffer
	rdata.Write(alg)
	rdata.Write(timeFudge)
	_ = binary.Write(&rdata, binary.BigEndian, uint16(len(sum)))
	rdata.Write(sum)
	rdata.Write(msg[0:2])           // Original ID
	rdata.Write([]byte{0, 0, 0, 0}) // Error, Other Len

	out := bytes.NewBuffer(append([]byte{}, msg...))
	out.Write(name)
	_ = binary.Write(out, binary.BigEndian, uint16(250)) // TYPE TSIG
	_ = binary.Write(out, binary.BigEndian, uint16(255)) // CLASS ANY
	_ = binary.Write(out, binary.BigEndian, uint32(0))
	_ = binary.Write(out, binary.BigEndian, uint16(rdata.Len()))
	out.Write(rdata.Bytes())
	b := out.Bytes()
	b[10], b[11] = 0, 1
	return b, sum, nil
}

func skipWireName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errors.New("truncated DNS name")
		}
		l := int(msg[off])
		if l == 0 {
			return off + 1, nil
		}
		if l&0xc0 == 0xc0 {
			if off+1 >= len(msg) {
				return 0, errors.New("truncated DNS pointer")
			}
			return off + 2, nil
		}
		if l&0xc0 != 0 {
			return 0, errors.New("invalid DNS label flag")
		}
		off += 1 + l
		if off > len(msg) {
			return 0, errors.New("truncated DNS label")
		}
	}
}

// verifyTSIGResponse checks the RFC 8945 §5.3 TSIG MAC appended as the final Additional RR of a server response.
func verifyTSIGResponse(resp, reqMAC []byte, keyName, secretRaw string, origID []byte, now time.Time) error {
	secret, err := decodeTSIGSecret(secretRaw)
	if err != nil {
		return err
	}
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	ns := int(binary.BigEndian.Uint16(resp[8:10]))
	ar := int(binary.BigEndian.Uint16(resp[10:12]))
	if ar < 1 {
		return errors.New("response missing TSIG record")
	}
	off := 12
	for range qd {
		if off, err = skipWireName(resp, off); err != nil || off+4 > len(resp) {
			return errors.New("malformed question section")
		}
		off += 4
	}
	skipRRs := an + ns + ar - 1
	for range skipRRs {
		if off, err = skipWireName(resp, off); err != nil || off+10 > len(resp) {
			return errors.New("malformed RR section")
		}
		rdlen := int(binary.BigEndian.Uint16(resp[off+8 : off+10]))
		off += 10 + rdlen
		if off > len(resp) {
			return errors.New("truncated RR")
		}
	}
	tsigStart := off
	if off, err = skipWireName(resp, off); err != nil || off+10 > len(resp) {
		return errors.New("malformed TSIG owner")
	}
	typ := binary.BigEndian.Uint16(resp[off : off+2])
	cls := binary.BigEndian.Uint16(resp[off+2 : off+4])
	rdlen := int(binary.BigEndian.Uint16(resp[off+8 : off+10]))
	rdataStart := off + 10
	if typ != 250 || cls != 255 || rdataStart+rdlen > len(resp) {
		return errors.New("final RR is not a valid TSIG")
	}
	rdata := resp[rdataStart : rdataStart+rdlen]
	algEnd, err := skipWireName(rdata, 0)
	if err != nil || algEnd+8+2 > len(rdata) {
		return errors.New("malformed TSIG RDATA")
	}
	timeSigned := uint64(rdata[algEnd])<<40 | uint64(rdata[algEnd+1])<<32 | uint64(rdata[algEnd+2])<<24 |
		uint64(rdata[algEnd+3])<<16 | uint64(rdata[algEnd+4])<<8 | uint64(rdata[algEnd+5])
	fudge := int64(binary.BigEndian.Uint16(rdata[algEnd+6 : algEnd+8]))
	if fudge > 300 {
		fudge = 300
	}
	diff := now.Unix() - int64(timeSigned)
	if diff < 0 {
		diff = -diff
	}
	if diff > fudge {
		return errors.New("TSIG timestamp outside fudge window")
	}
	macSize := int(binary.BigEndian.Uint16(rdata[algEnd+8 : algEnd+10]))
	macStart := algEnd + 10
	if macStart+macSize+6 > len(rdata) {
		return errors.New("malformed TSIG MAC field")
	}
	gotMAC := rdata[macStart : macStart+macSize]
	tsigErr := binary.BigEndian.Uint16(rdata[macStart+macSize+2 : macStart+macSize+4])
	if tsigErr != 0 {
		return fmt.Errorf("server returned TSIG error %d", tsigErr)
	}
	otherLen := int(binary.BigEndian.Uint16(rdata[macStart+macSize+4 : macStart+macSize+6]))
	if macStart+macSize+6+otherLen > len(rdata) {
		return errors.New("truncated TSIG other data")
	}
	otherData := rdata[macStart+macSize+6 : macStart+macSize+6+otherLen]

	canonName, _ := encodeDNSNameChecked(strings.ToLower(keyName))
	canonAlg, _ := encodeDNSNameChecked("hmac-sha256")
	unsigned := append([]byte{}, resp[:tsigStart]...)
	copy(unsigned[0:2], origID)
	binary.BigEndian.PutUint16(unsigned[10:12], uint16(ar-1))

	m := hmac.New(sha256.New, secret)
	var rl [2]byte
	binary.BigEndian.PutUint16(rl[:], uint16(len(reqMAC)))
	m.Write(rl[:])
	m.Write(reqMAC)
	m.Write(unsigned)
	m.Write(canonName)
	m.Write([]byte{0x00, 0xff, 0, 0, 0, 0})
	m.Write(canonAlg)
	m.Write(rdata[algEnd : algEnd+8])
	m.Write(rdata[macStart+macSize+2 : macStart+macSize+6])
	m.Write(otherData)
	if !hmac.Equal(gotMAC, m.Sum(nil)) {
		return errors.New("TSIG MAC mismatch")
	}
	return nil
}

func encodeDNSNameChecked(name string) ([]byte, error) {
	trimmed := strings.Trim(strings.TrimSpace(name), ".")
	if len(trimmed) > 253 {
		return nil, errors.New("DNS name exceeds 253 bytes")
	}
	var out []byte
	for _, label := range strings.Split(trimmed, ".") {
		if label == "" {
			continue
		}
		if len(label) > 63 {
			return nil, errors.New("DNS label exceeds 63 bytes")
		}
		out = append(out, byte(len(label)))
		out = append(out, []byte(label)...)
	}
	return append(out, 0x00), nil
}

// --- Generic signed webhook DNS solver ---
type webhookDNSSolver struct {
	PresentURL string `json:"present_url"`
	CleanupURL string `json:"cleanup_url"`
	HMACSecret string `json:"hmac_secret"`
}

func (w *webhookDNSSolver) PresentTXT(ctx context.Context, fqdn, txtValue string) error {
	return w.call(ctx, w.PresentURL, fqdn, txtValue)
}

func (w *webhookDNSSolver) CleanUpTXT(ctx context.Context, fqdn, txtValue string) error {
	return w.call(ctx, w.CleanupURL, fqdn, txtValue)
}

func (w *webhookDNSSolver) call(ctx context.Context, targetURL, fqdn, txtValue string) error {
	body, _ := json.Marshal(map[string]string{"fqdn": fqdn, "value": txtValue})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req.Header.Set("X-AutoCert-Timestamp", ts)
	if w.HMACSecret != "" {
		mac := hmac.New(sha256.New, []byte(w.HMACSecret))
		mac.Write(body)
		req.Header.Set("X-AutoCert-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		macV2 := hmac.New(sha256.New, []byte(w.HMACSecret))
		macV2.Write([]byte(ts))
		macV2.Write([]byte("."))
		macV2.Write(body)
		req.Header.Set("X-AutoCert-Signature-V2", "sha256="+hex.EncodeToString(macV2.Sum(nil)))
	}
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy:       netguard.Proxy(netguard.Options{BlockLoopback: true}),
			DialContext: netguard.Dialer(10*time.Second, netguard.Options{BlockLoopback: true}).DialContext,
		},
		CheckRedirect: netguard.NoRedirects,
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook DNS solver HTTP %d", resp.StatusCode)
	}
	return nil
}

// =============================================================================
// Live CNAME delegation & DNS checker for the web UI
// =============================================================================

type CNAMEDiagnostic struct {
	Domain             string   `json:"domain"`
	AcmeRecordFQDN     string   `json:"acme_record_fqdn"`
	ExpectedTargetFQDN string   `json:"expected_target_fqdn,omitempty"`
	ObservedCNAME      string   `json:"observed_cname,omitempty"`
	ObservedTXT        []string `json:"observed_txt"`
	DelegationReady    bool     `json:"delegation_ready"`
	Message            string   `json:"message"`
}

// CheckCNAMEDelegation checks the CNAME delegation using the system resolver; Message is in the language lang.
func CheckCNAMEDelegation(ctx context.Context, domain, challengeAliasDomain string, lang i18n.Lang) CNAMEDiagnostic {
	return CheckCNAMEDelegationVia(ctx, "", domain, challengeAliasDomain, lang)
}

// CheckCNAMEDelegationVia checks the CNAME delegation via a configured DNS resolver (host:port); Message is in lang.
func CheckCNAMEDelegationVia(ctx context.Context, dnsServer, domain, challengeAliasDomain string, lang i18n.Lang) CNAMEDiagnostic {
	cleanDom := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(domain)), "*.")
	cleanDom = strings.TrimSuffix(cleanDom, ".")
	acmeFQDN := "_acme-challenge." + cleanDom
	expected := ""
	if strings.TrimSpace(challengeAliasDomain) != "" {
		expected = ResolveChallengeRecordName(cleanDom, challengeAliasDomain)
	}

	resolver := net.DefaultResolver
	if srv := strings.TrimSpace(dnsServer); srv != "" {
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(dCtx context.Context, network, _ string) (net.Conn, error) {
				return netguard.Dialer(5*time.Second, netguard.Options{BlockLoopback: false}).DialContext(dCtx, network, srv)
			},
		}
	}

	cname, cnameErr := resolver.LookupCNAME(ctx, acmeFQDN)
	cname = strings.TrimSuffix(strings.ToLower(cname), ".")
	txts, _ := resolver.LookupTXT(ctx, acmeFQDN)
	if txts == nil {
		txts = []string{}
	}

	diag := CNAMEDiagnostic{
		Domain:             cleanDom,
		AcmeRecordFQDN:     acmeFQDN,
		ExpectedTargetFQDN: expected,
		ObservedCNAME:      cname,
		ObservedTXT:        txts,
	}

	if expected != "" {
		if cnameErr == nil && cname == strings.ToLower(expected) {
			diag.DelegationReady = true
			diag.Message = i18n.T(lang, "msg.dns.diag_cname_ok", acmeFQDN, expected)
		} else {
			diag.DelegationReady = false
			diag.Message = i18n.T(lang, "msg.dns.diag_cname_missing", acmeFQDN, expected)
		}
	} else {
		diag.DelegationReady = true
		diag.Message = i18n.T(lang, "msg.dns.diag_direct", acmeFQDN, len(txts))
	}
	return diag
}
