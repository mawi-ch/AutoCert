package acmeclient

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/modules"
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
	case "exoscale":
		var ex exoscaleSolver
		if err := json.Unmarshal(credentialsJSON, &ex); err != nil || ex.APIKey == "" || ex.APISecret == "" || ex.DomainID == "" {
			return nil, errors.New("exoscale requires api_key, api_secret and domain_id")
		}
		return &ex, nil
	case "rfc2136":
		var r rfc2136Solver
		if err := json.Unmarshal(credentialsJSON, &r); err != nil || r.Nameserver == "" || r.Zone == "" {
			return nil, errors.New("rfc2136 requires nameserver, zone, tsig_key_name and tsig_secret_hex")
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
		if err := json.Unmarshal(credentialsJSON, &w); err != nil || w.PresentURL == "" {
			return nil, errors.New("webhook requires present_url and cleanup_url")
		}
		return &w, nil
	default:
		if id, ok := modules.IDFromCode(strings.TrimSpace(providerCode)); ok {
			return newModuleSolver(id, credentialsJSON)
		}
		return nil, fmt.Errorf("unsupported DNS-01 provider: %s", providerCode)
	}
}

// recordIDs remembers the record ID per TXT (name + value): an order with several names creates several records,
// and each one has to be deleted again during cleanup.
type recordIDs struct {
	mu  sync.Mutex
	ids map[string]string
}

func (r *recordIDs) put(fqdn, value, id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ids == nil {
		r.ids = map[string]string{}
	}
	r.ids[fqdn+"|"+value] = id
}

func (r *recordIDs) take(fqdn, value string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := r.ids[fqdn+"|"+value]
	delete(r.ids, fqdn+"|"+value)
	return id
}

// --- RFC 2136 dynamic DNS update solver (with TSIG HMAC-SHA256) ---
type rfc2136Solver struct {
	Nameserver    string `json:"nameserver"` // z. B. ns1.intern.firma.ch:53
	Zone          string `json:"zone"`
	TSIGKeyName   string `json:"tsig_key_name"`
	TSIGSecretHex string `json:"tsig_secret_hex"`
}

func (r *rfc2136Solver) PresentTXT(ctx context.Context, fqdn, txtValue string) error {
	return r.sendDNSUpdate(ctx, fqdn, txtValue, false)
}

func (r *rfc2136Solver) CleanUpTXT(ctx context.Context, fqdn, txtValue string) error {
	return r.sendDNSUpdate(ctx, fqdn, txtValue, true)
}

func (r *rfc2136Solver) sendDNSUpdate(ctx context.Context, fqdn, txtValue string, remove bool) error {
	pkt := buildRFC2136Packet(r.Zone, fqdn, txtValue, remove, r.TSIGKeyName, r.TSIGSecretHex)
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "udp", r.Nameserver)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(pkt); err != nil {
		return err
	}
	resp := make([]byte, 512)
	n, err := conn.Read(resp)
	if err != nil || n < 12 {
		return fmt.Errorf("rfc2136 response invalid: %w", err)
	}
	rcode := resp[3] & 0x0f
	if rcode != 0 {
		return fmt.Errorf("rfc2136 DNS server lehnte UPDATE ab (RCODE=%d)", rcode)
	}
	return nil
}

func buildRFC2136Packet(zone, fqdn, txt string, remove bool, tsigName, tsigHex string) []byte {
	var buf bytes.Buffer
	// Header: ID=0x4143, Flags=0x2800 (Opcode=5 UPDATE), ZOCOUNT=1, PRCOUNT=0, UPCOUNT=1, ADCOUNT=0
	_ = binary.Write(&buf, binary.BigEndian, uint16(0x4143))
	_ = binary.Write(&buf, binary.BigEndian, uint16(0x2800))
	_ = binary.Write(&buf, binary.BigEndian, uint16(1))
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))
	_ = binary.Write(&buf, binary.BigEndian, uint16(1))
	adCount := uint16(0)
	if tsigName != "" && tsigHex != "" {
		adCount = 1
	}
	_ = binary.Write(&buf, binary.BigEndian, adCount)

	// Zone Section: QNAME=zone, ZTYPE=SOA(6), ZCLASS=IN(1)
	buf.Write(encodeDNSName(zone))
	_ = binary.Write(&buf, binary.BigEndian, uint16(6))
	_ = binary.Write(&buf, binary.BigEndian, uint16(1))

	// Update Section: NAME=fqdn, TYPE=TXT(16)
	buf.Write(encodeDNSName(fqdn))
	_ = binary.Write(&buf, binary.BigEndian, uint16(16))
	if remove {
		_ = binary.Write(&buf, binary.BigEndian, uint16(254)) // CLASS NONE
		_ = binary.Write(&buf, binary.BigEndian, uint32(0))
	} else {
		_ = binary.Write(&buf, binary.BigEndian, uint16(1)) // CLASS IN
		_ = binary.Write(&buf, binary.BigEndian, uint32(60))
	}
	rdata := append([]byte{byte(len(txt))}, []byte(txt)...)
	_ = binary.Write(&buf, binary.BigEndian, uint16(len(rdata)))
	buf.Write(rdata)

	if adCount == 1 {
		return appendTSIG(buf.Bytes(), tsigName, tsigHex, time.Now())
	}
	return buf.Bytes()
}

// appendTSIG signs the message per RFC 8945 (hmac-sha256): MAC over the message without TSIG (ARCOUNT 0)
// plus the TSIG variables, then the TSIG RR is appended and ARCOUNT set to 1.
func appendTSIG(msg []byte, keyName, secretHex string, now time.Time) []byte {
	secret, _ := hex.DecodeString(secretHex)
	name := encodeDNSName(strings.ToLower(keyName))
	alg := encodeDNSName("hmac-sha256")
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
	return b
}

func encodeDNSName(name string) []byte {
	var out []byte
	for _, label := range strings.Split(strings.Trim(name, "."), ".") {
		if label == "" {
			continue
		}
		out = append(out, byte(len(label)))
		out = append(out, []byte(label)...)
	}
	return append(out, 0x00)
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
	if w.HMACSecret != "" {
		mac := hmac.New(sha256.New, []byte(w.HMACSecret))
		mac.Write(body)
		req.Header.Set("X-AutoCert-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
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
// Swiss cloud: Exoscale DNS v2 (ch-dk-2 Zurich / ch-gva-2 Geneva)
// =============================================================================

type exoscaleSolver struct {
	APIKey       string `json:"api_key"`
	APISecret    string `json:"api_secret"`
	DomainID     string `json:"domain_id"`
	ZoneEndpoint string `json:"zone_endpoint"`
	recIDs       recordIDs
}

func (ex *exoscaleSolver) endpoint() string {
	if strings.TrimSpace(ex.ZoneEndpoint) != "" {
		return strings.TrimRight(ex.ZoneEndpoint, "/")
	}
	return "https://api-ch-dk-2.exoscale.com" // Default: Swiss data center in Zurich
}

func (ex *exoscaleSolver) PresentTXT(ctx context.Context, fqdn, txtValue string) error {
	path := fmt.Sprintf("/v2/dns-domain/%s/record", ex.DomainID)
	body, _ := json.Marshal(map[string]any{
		"name":   fqdn,
		"type":   "TXT",
		"string": txtValue,
		"ttl":    60,
	})
	respBody, err := ex.doSignedV2(ctx, http.MethodPost, path, body)
	if err != nil {
		return err
	}
	var out struct {
		Reference struct {
			ID string `json:"id"`
		} `json:"reference"`
	}
	_ = json.Unmarshal(respBody, &out)
	ex.recIDs.put(fqdn, txtValue, out.Reference.ID)
	return nil
}

func (ex *exoscaleSolver) CleanUpTXT(ctx context.Context, fqdn, txtValue string) error {
	recID := ex.recIDs.take(fqdn, txtValue)
	if recID == "" {
		return nil
	}
	path := fmt.Sprintf("/v2/dns-domain/%s/record/%s", ex.DomainID, recID)
	_, _ = ex.doSignedV2(ctx, http.MethodDelete, path, nil)
	return nil
}

func (ex *exoscaleSolver) doSignedV2(ctx context.Context, method, reqPath string, body []byte) ([]byte, error) {
	exp := time.Now().UTC().Add(5 * time.Minute).Unix()
	msg := fmt.Sprintf("%s %s\n%s\n\n\n%d", method, reqPath, string(body), exp)
	mac := hmac.New(sha256.New, []byte(ex.APISecret))
	mac.Write([]byte(msg))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	authHdr := fmt.Sprintf("EXO2-HMAC-SHA256 credential=%s,expires=%d,signature=%s", ex.APIKey, exp, sig)

	req, err := http.NewRequestWithContext(ctx, method, ex.endpoint()+reqPath, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", authHdr)
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("exoscale DNS v2 HTTP %d", resp.StatusCode)
	}
	var out bytes.Buffer
	_, _ = out.ReadFrom(resp.Body)
	return out.Bytes(), nil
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

// CheckCNAMEDelegation checks the CNAME delegation; Message is in the language lang.
func CheckCNAMEDelegation(ctx context.Context, domain, challengeAliasDomain string, lang i18n.Lang) CNAMEDiagnostic {
	cleanDom := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(domain)), "*.")
	cleanDom = strings.TrimSuffix(cleanDom, ".")
	acmeFQDN := "_acme-challenge." + cleanDom
	expected := ""
	if strings.TrimSpace(challengeAliasDomain) != "" {
		expected = ResolveChallengeRecordName(cleanDom, challengeAliasDomain)
	}

	cname, cnameErr := net.DefaultResolver.LookupCNAME(ctx, acmeFQDN)
	cname = strings.TrimSuffix(strings.ToLower(cname), ".")
	txts, _ := net.DefaultResolver.LookupTXT(ctx, acmeFQDN)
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
