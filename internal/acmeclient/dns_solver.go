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

	"github.com/mawi-ch/AutoCert/internal/modules"
)

// DNSChallengeSolver definiert die modulare Schnittstelle für alle DNS-01 Provider.
type DNSChallengeSolver interface {
	PresentTXT(ctx context.Context, fqdn, txtValue string) error
	CleanUpTXT(ctx context.Context, fqdn, txtValue string) error
}

// ResolveChallengeRecordName berechnet den effektiven DNS-TXT-Namen für DNS-01.
// Ist challengeAliasDomain gesetzt (CNAME-Delegation), schreibt AutoCert ausschliesslich in die
// isolierte Challenge-Zone und benötigt KEINE Schreibrechte auf der produktiven Hauptzone!
func ResolveChallengeRecordName(domain, challengeAliasDomain string) string {
	base := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(domain)), "*.")
	base = strings.TrimSuffix(base, ".")
	alias := strings.Trim(strings.ToLower(strings.TrimSpace(challengeAliasDomain)), ".")
	if alias == "" {
		return "_acme-challenge." + base
	}
	// Beispiel: domain="*.example.org", alias="acme-auth.example.com"
	// Kunde setzt einmalig CNAME: _acme-challenge.example.org -> _acme-challenge.example.org.acme-auth.example.com
	return fmt.Sprintf("_acme-challenge.%s.%s", base, alias)
}

// NewSolver erstellt anhand des Provider-Codes und der entschlüsselten Credentials den passenden DNS-01-Treiber.
func NewSolver(providerCode string, credentialsJSON []byte) (DNSChallengeSolver, error) {
	switch strings.ToLower(strings.TrimSpace(providerCode)) {
	case "infomaniak":
		var ik infomaniakSolver
		if err := json.Unmarshal(credentialsJSON, &ik); err != nil || ik.APIToken == "" || ik.ZoneName == "" {
			return nil, errors.New("infomaniak erfordert api_token und zone_name")
		}
		return &ik, nil
	case "exoscale":
		var ex exoscaleSolver
		if err := json.Unmarshal(credentialsJSON, &ex); err != nil || ex.APIKey == "" || ex.APISecret == "" || ex.DomainID == "" {
			return nil, errors.New("exoscale erfordert api_key, api_secret und domain_id")
		}
		return &ex, nil
	case "ionos":
		var ioS ionosSolver
		if err := json.Unmarshal(credentialsJSON, &ioS); err != nil || ioS.APIKey == "" || ioS.ZoneID == "" {
			return nil, errors.New("ionos erfordert api_key und zone_id")
		}
		return &ioS, nil
	case "netcup":
		var nc netcupSolver
		if err := json.Unmarshal(credentialsJSON, &nc); err != nil || nc.CustomerNumber == "" || nc.APIKey == "" || nc.APIPassword == "" || nc.ZoneName == "" {
			return nil, errors.New("netcup erfordert customer_number, api_key, api_password und zone_name")
		}
		return &nc, nil
	case "cloudflare":
		var c cloudflareSolver
		if err := json.Unmarshal(credentialsJSON, &c); err != nil || c.APIToken == "" || c.ZoneID == "" {
			return nil, errors.New("cloudflare erfordert api_token und zone_id")
		}
		return &c, nil
	case "hetzner":
		var h hetznerSolver
		if err := json.Unmarshal(credentialsJSON, &h); err != nil || h.APIToken == "" || h.ZoneID == "" {
			return nil, errors.New("hetzner erfordert api_token und zone_id")
		}
		return &h, nil
	case "azure":
		var a azureDNSSolver
		if err := json.Unmarshal(credentialsJSON, &a); err != nil || a.SubscriptionID == "" || a.ZoneName == "" {
			return nil, errors.New("azure erfordert subscription_id, resource_group, zone_name und bearer_token")
		}
		return &a, nil
	case "powerdns", "infoblox":
		var p powerDNSSolver
		if err := json.Unmarshal(credentialsJSON, &p); err != nil || p.ServerURL == "" || p.APIKey == "" {
			return nil, errors.New("powerdns/infoblox erfordert server_url, zone und api_key")
		}
		return &p, nil
	case "rfc2136":
		var r rfc2136Solver
		if err := json.Unmarshal(credentialsJSON, &r); err != nil || r.Nameserver == "" || r.Zone == "" {
			return nil, errors.New("rfc2136 erfordert nameserver, zone, tsig_key_name und tsig_secret_hex")
		}
		return &r, nil
	case "webhook":
		var w webhookDNSSolver
		if err := json.Unmarshal(credentialsJSON, &w); err != nil || w.PresentURL == "" {
			return nil, errors.New("webhook erfordert present_url und cleanup_url")
		}
		return &w, nil
	default:
		if id, ok := modules.IDFromCode(strings.TrimSpace(providerCode)); ok {
			return newModuleSolver(id, credentialsJSON)
		}
		return nil, fmt.Errorf("nicht unterstützter DNS-01 Provider: %s", providerCode)
	}
}

// recordIDs merkt sich die Record-ID je TXT (Name + Wert): Eine Order mit mehreren Namen legt mehrere Records an,
// und jeder muss beim Aufräumen wieder gelöscht werden.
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

// --- 1. Cloudflare DNS v4 Solver ---
type cloudflareSolver struct {
	APIToken string `json:"api_token"`
	ZoneID   string `json:"zone_id"`
	recIDs   recordIDs
}

func (c *cloudflareSolver) PresentTXT(ctx context.Context, fqdn, txtValue string) error {
	payload, _ := json.Marshal(map[string]any{
		"type":    "TXT",
		"name":    fqdn,
		"content": txtValue,
		"ttl":     60,
	})
	url := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records", c.ZoneID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("cloudflare TXT create HTTP %d", resp.StatusCode)
	}
	var out struct {
		Result struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	c.recIDs.put(fqdn, txtValue, out.Result.ID)
	return nil
}

func (c *cloudflareSolver) CleanUpTXT(ctx context.Context, fqdn, txtValue string) error {
	recID := c.recIDs.take(fqdn, txtValue)
	if recID == "" {
		return nil
	}
	url := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", c.ZoneID, recID)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIToken)
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// --- 2. Hetzner DNS Solver ---
type hetznerSolver struct {
	APIToken string `json:"api_token"`
	ZoneID   string `json:"zone_id"`
	ZoneName string `json:"zone_name"`
	recIDs   recordIDs
}

func (h *hetznerSolver) PresentTXT(ctx context.Context, fqdn, txtValue string) error {
	relName := strings.TrimSuffix(fqdn, "."+strings.TrimSuffix(h.ZoneName, "."))
	payload, _ := json.Marshal(map[string]any{
		"zone_id": h.ZoneID,
		"type":    "TXT",
		"name":    relName,
		"value":   fmt.Sprintf("%q", txtValue),
		"ttl":     60,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://dns.hetzner.com/api/v1/records", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Auth-API-Token", h.APIToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("hetzner TXT create HTTP %d", resp.StatusCode)
	}
	var out struct {
		Record struct {
			ID string `json:"id"`
		} `json:"record"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	h.recIDs.put(fqdn, txtValue, out.Record.ID)
	return nil
}

func (h *hetznerSolver) CleanUpTXT(ctx context.Context, fqdn, txtValue string) error {
	recID := h.recIDs.take(fqdn, txtValue)
	if recID == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, "https://dns.hetzner.com/api/v1/records/"+recID, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Auth-API-Token", h.APIToken)
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// --- 3. Microsoft Azure DNS Solver ---
type azureDNSSolver struct {
	SubscriptionID string `json:"subscription_id"`
	ResourceGroup  string `json:"resource_group"`
	ZoneName       string `json:"zone_name"`
	BearerToken    string `json:"bearer_token"`
}

func (a *azureDNSSolver) PresentTXT(ctx context.Context, fqdn, txtValue string) error {
	rel := strings.TrimSuffix(fqdn, "."+strings.TrimSuffix(a.ZoneName, "."))
	u := fmt.Sprintf("https://management.azure.com/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Network/dnsZones/%s/TXT/%s?api-version=2018-05-01",
		a.SubscriptionID, a.ResourceGroup, a.ZoneName, rel)
	payload, _ := json.Marshal(map[string]any{
		"properties": map[string]any{
			"TTL":        60,
			"TXTRecords": []map[string]any{{"value": []string{txtValue}}},
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.BearerToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("azure DNS PUT HTTP %d", resp.StatusCode)
	}
	return nil
}

func (a *azureDNSSolver) CleanUpTXT(ctx context.Context, fqdn, _ string) error {
	rel := strings.TrimSuffix(fqdn, "."+strings.TrimSuffix(a.ZoneName, "."))
	u := fmt.Sprintf("https://management.azure.com/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Network/dnsZones/%s/TXT/%s?api-version=2018-05-01",
		a.SubscriptionID, a.ResourceGroup, a.ZoneName, rel)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.BearerToken)
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// --- 4. PowerDNS / Infoblox REST Solver ---
type powerDNSSolver struct {
	ServerURL string `json:"server_url"`
	Zone      string `json:"zone"`
	APIKey    string `json:"api_key"`
}

func (p *powerDNSSolver) PresentTXT(ctx context.Context, fqdn, txtValue string) error {
	return p.patchRRSet(ctx, fqdn, "REPLACE", []map[string]any{
		{"content": fmt.Sprintf("%q", txtValue), "disabled": false},
	})
}

func (p *powerDNSSolver) CleanUpTXT(ctx context.Context, fqdn, _ string) error {
	return p.patchRRSet(ctx, fqdn, "DELETE", nil)
}

func (p *powerDNSSolver) patchRRSet(ctx context.Context, fqdn, changeType string, records []map[string]any) error {
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}
	zone := p.Zone
	if !strings.HasSuffix(zone, ".") {
		zone += "."
	}
	payload, _ := json.Marshal(map[string]any{
		"rrsets": []map[string]any{
			{
				"name":       fqdn,
				"type":       "TXT",
				"ttl":        60,
				"changetype": changeType,
				"records":    records,
			},
		},
	})
	u := fmt.Sprintf("%s/api/v1/servers/localhost/zones/%s", strings.TrimRight(p.ServerURL, "/"), zone)
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, u, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("X-API-Key", p.APIKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("powerdns PATCH HTTP %d", resp.StatusCode)
	}
	return nil
}

// --- 5. RFC 2136 Dynamic DNS Update Solver (mit TSIG HMAC-SHA256) ---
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
		return fmt.Errorf("rfc2136 antwort ungültig: %w", err)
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

// appendTSIG signiert die Nachricht nach RFC 8945 (hmac-sha256): MAC über die Nachricht ohne TSIG (ARCOUNT 0)
// plus TSIG-Variablen, danach wird der TSIG-RR angehängt und ARCOUNT auf 1 gesetzt.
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

// --- 6. Generischer Signierter Webhook DNS Solver ---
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
// 7. Schweizer Anbieter: Infomaniak DNS REST API v2 (Genf / Winterthur)
// =============================================================================

type infomaniakSolver struct {
	APIToken string `json:"api_token"`
	ZoneName string `json:"zone_name"`
	recIDs   recordIDs
}

func (ik *infomaniakSolver) PresentTXT(ctx context.Context, fqdn, txtValue string) error {
	zone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ik.ZoneName)), ".")
	source := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	source = strings.TrimSuffix(source, "."+zone)
	if source == zone {
		source = "@"
	}
	payload, _ := json.Marshal(map[string]any{
		"source": source,
		"type":   "TXT",
		"target": txtValue,
		"ttl":    60,
	})
	u := fmt.Sprintf("https://api.infomaniak.com/2/zones/%s/records", zone)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+ik.APIToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("infomaniak DNS POST HTTP %d", resp.StatusCode)
	}
	var out struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	ik.recIDs.put(fqdn, txtValue, out.Data.ID)
	return nil
}

func (ik *infomaniakSolver) CleanUpTXT(ctx context.Context, fqdn, txtValue string) error {
	recID := ik.recIDs.take(fqdn, txtValue)
	if recID == "" {
		return nil
	}
	zone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ik.ZoneName)), ".")
	u := fmt.Sprintf("https://api.infomaniak.com/2/zones/%s/records/%s", zone, recID)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+ik.APIToken)
	if resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req); err == nil {
		resp.Body.Close()
	}
	return nil
}

// =============================================================================
// 8. Schweizer Cloud: Exoscale DNS v2 (ch-dk-2 Zürich / ch-gva-2 Genf)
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
	return "https://api-ch-dk-2.exoscale.com" // Standard: Schweizer Rechenzentrum Zürich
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
// 9. IONOS DNS v1 & 10. Netcup CCP JSON API (DACH)
// =============================================================================

type ionosSolver struct {
	APIKey string `json:"api_key"`
	ZoneID string `json:"zone_id"`
}

func (ioS *ionosSolver) PresentTXT(ctx context.Context, fqdn, txtValue string) error {
	payload, _ := json.Marshal([]map[string]any{
		{"name": fqdn, "type": "TXT", "content": txtValue, "ttl": 60, "disabled": false},
	})
	u := fmt.Sprintf("https://api.hosting.ionos.com/dns/v1/zones/%s/records", ioS.ZoneID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("X-API-Key", ioS.APIKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("ionos DNS POST HTTP %d", resp.StatusCode)
	}
	return nil
}

func (ioS *ionosSolver) CleanUpTXT(_ context.Context, _, _ string) error { return nil }

type netcupSolver struct {
	CustomerNumber string `json:"customer_number"`
	APIKey         string `json:"api_key"`
	APIPassword    string `json:"api_password"`
	ZoneName       string `json:"zone_name"`
}

func (nc *netcupSolver) PresentTXT(ctx context.Context, fqdn, txtValue string) error {
	return nc.modifyTXT(ctx, fqdn, txtValue, false)
}

func (nc *netcupSolver) CleanUpTXT(ctx context.Context, fqdn, txtValue string) error {
	return nc.modifyTXT(ctx, fqdn, txtValue, true)
}

func (nc *netcupSolver) modifyTXT(ctx context.Context, fqdn, txtValue string, del bool) error {
	endpoint := "https://ccp.netcup.net/run/webservice/servers/endpoint.php?JSON"
	loginBody, _ := json.Marshal(map[string]any{
		"action": "login",
		"param": map[string]string{
			"customernumber": nc.CustomerNumber,
			"apikey":         nc.APIKey,
			"apipassword":    nc.APIPassword,
		},
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(loginBody))
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	var loginResp struct {
		ResponseData struct {
			APISessionID string `json:"apisessionid"`
		} `json:"responsedata"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&loginResp)
	resp.Body.Close()
	if loginResp.ResponseData.APISessionID == "" {
		return errors.New("netcup CCP API-Login fehlgeschlagen")
	}

	host := strings.TrimSuffix(strings.TrimSuffix(fqdn, "."), "."+strings.TrimSuffix(nc.ZoneName, "."))
	updBody, _ := json.Marshal(map[string]any{
		"action": "updateDnsRecords",
		"param": map[string]any{
			"domainname":     nc.ZoneName,
			"customernumber": nc.CustomerNumber,
			"apikey":         nc.APIKey,
			"apisessionid":   loginResp.ResponseData.APISessionID,
			"dnsrecordset": map[string]any{
				"dnsrecords": []map[string]any{
					{
						"hostname":     host,
						"type":         "TXT",
						"destination":  txtValue,
						"deleterecord": del,
					},
				},
			},
		},
	})
	uReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(updBody))
	uReq.Header.Set("Content-Type", "application/json")
	uResp, err := (&http.Client{Timeout: 15 * time.Second}).Do(uReq)
	if err != nil {
		return err
	}
	uResp.Body.Close()
	return nil
}

// =============================================================================
// Live CNAME-Delegations- & DNS-Prüfer für das WebGUI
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

func CheckCNAMEDelegation(ctx context.Context, domain, challengeAliasDomain string) CNAMEDiagnostic {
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
			diag.Message = fmt.Sprintf("Perfekt! %s zeigt korrekt per CNAME auf %s.", acmeFQDN, expected)
		} else {
			diag.DelegationReady = false
			diag.Message = fmt.Sprintf("Noch kein passender CNAME gefunden. Bitte im DNS-Panel (z. B. Hostpoint/cyon/Metanet) setzen: %s CNAME %s.", acmeFQDN, expected)
		}
	} else {
		diag.DelegationReady = true
		diag.Message = fmt.Sprintf("Direktmodus aktiv (Schreibzugriff direkt auf %s). Beobachtete TXT-Einträge: %d", acmeFQDN, len(txts))
	}
	return diag
}
