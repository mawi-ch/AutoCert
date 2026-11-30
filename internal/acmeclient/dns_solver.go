package acmeclient

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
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
	// Beispiel: domain="*.kunde.ch", alias="acme-auth.mawi.ch"
	// Kunde setzt einmalig CNAME: _acme-challenge.kunde.ch -> _acme-challenge.kunde.ch.acme-auth.mawi.ch
	return fmt.Sprintf("_acme-challenge.%s.%s", base, alias)
}

// WaitForDNSPropagation prüft ausgehend per DNS-Abfrage, ob der TXT-Wert sichtbar propagiert ist.
func WaitForDNSPropagation(ctx context.Context, lookupRecordName, expectedTXT string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		txts, err := net.DefaultResolver.LookupTXT(ctx, lookupRecordName)
		if err == nil {
			for _, t := range txts {
				if strings.TrimSpace(t) == expectedTXT {
					return nil
				}
			}
		}
		time.Sleep(3 * time.Second)
	}
	return fmt.Errorf("DNS-01 TXT-Propagation für %s nach %s nicht bestätigt", lookupRecordName, timeout)
}

// NewSolver erstellt anhand des Provider-Codes und der entschlüsselten Credentials den passenden DNS-01-Treiber.
func NewSolver(providerCode string, credentialsJSON []byte) (DNSChallengeSolver, error) {
	switch strings.ToLower(strings.TrimSpace(providerCode)) {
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
		return nil, fmt.Errorf("nicht unterstützter DNS-01 Provider: %s", providerCode)
	}
}

// --- 1. Cloudflare DNS v4 Solver ---
type cloudflareSolver struct {
	APIToken string `json:"api_token"`
	ZoneID   string `json:"zone_id"`
	recID    string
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
	c.recID = out.Result.ID
	return nil
}

func (c *cloudflareSolver) CleanUpTXT(ctx context.Context, fqdn, _ string) error {
	if c.recID == "" {
		return nil
	}
	url := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", c.ZoneID, c.recID)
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
	recID    string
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
	h.recID = out.Record.ID
	return nil
}

func (h *hetznerSolver) CleanUpTXT(ctx context.Context, _, _ string) error {
	if h.recID == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, "https://dns.hetzner.com/api/v1/records/"+h.recID, nil)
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
		secret, _ := hex.DecodeString(tsigHex)
		mac := hmac.New(sha256.New, secret)
		mac.Write(buf.Bytes())
		sig := mac.Sum(nil)
		// Vereinfachter TSIG RR (TYPE 250, CLASS ANY 255)
		buf.Write(encodeDNSName(tsigName))
		_ = binary.Write(&buf, binary.BigEndian, uint16(250))
		_ = binary.Write(&buf, binary.BigEndian, uint16(255))
		_ = binary.Write(&buf, binary.BigEndian, uint32(0))
		_ = binary.Write(&buf, binary.BigEndian, uint16(len(sig)))
		buf.Write(sig)
	}
	return buf.Bytes()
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
