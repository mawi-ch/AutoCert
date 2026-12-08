// Package dnscheck prüft DNS-Voraussetzungen für Zertifikate: CAA (RFC 8659/8657), DNSSEC-Status des Resolvers
// und konsistente autoritative Nameserver. Ergebnisse tragen einen Code für die übersetzten Texte der Oberfläche.
package dnscheck

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
)

type Status string

const (
	OK   Status = "ok"
	Warn Status = "warn"
	Fail Status = "fail"
)

// Result: Check ist caa, dnssec oder ns; Code wählt den Text in der Oberfläche, Args füllt dessen Platzhalter.
type Result struct {
	Check  string            `json:"check"`
	Status Status            `json:"status"`
	Code   string            `json:"code"`
	Args   map[string]string `json:"args,omitempty"`
}

// caaIssuers ordnet bekannte ACME-Verzeichnisse ihrer CAA-Kennung zu (Directory-Host-Suffix -> Issuer-Domain).
var caaIssuers = []struct{ host, issuer string }{
	{"letsencrypt.org", "letsencrypt.org"},
	{"zerossl.com", "sectigo.com"},
	{"sectigo.com", "sectigo.com"},
	{"pki.goog", "pki.goog"},
	{"buypass.com", "buypass.com"},
	{"ssl.com", "ssl.com"},
	{"digicert.com", "digicert.com"},
	{"swisssign.com", "swisssign.com"},
}

// IssuerForDirectory liefert die CAA-Kennung der CA hinter einer ACME-Verzeichnis-URL ("" = unbekannt).
func IssuerForDirectory(directoryURL string) string {
	u, err := url.Parse(directoryURL)
	if err != nil {
		return ""
	}
	h := strings.ToLower(u.Hostname())
	for _, c := range caaIssuers {
		if h == c.host || strings.HasSuffix(h, "."+c.host) {
			return c.issuer
		}
	}
	return ""
}

type caaRecord struct {
	Critical bool
	Tag      string
	Value    string
}

func parseCAA(data []byte) (caaRecord, bool) {
	if len(data) < 2 || int(data[1]) == 0 || 2+int(data[1]) > len(data) {
		return caaRecord{}, false
	}
	tl := int(data[1])
	return caaRecord{Critical: data[0]&0x80 != 0, Tag: strings.ToLower(string(data[2 : 2+tl])), Value: string(data[2+tl:])}, true
}

// relevantCAA sucht das massgebliche CAA-RRset: erst der Name selbst, dann jeweils die Elternebene (RFC 8659 §3).
// Der rekursive Resolver folgt CNAMEs, deshalb zählen CAA-Einträge in der Antwort unabhängig vom Besitzernamen.
func relevantCAA(ctx context.Context, server, name string) ([]caaRecord, string, error) {
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	for i := range labels {
		n := strings.Join(labels[i:], ".")
		resp, err := query(ctx, server, n, typeCAA, true)
		if err != nil {
			return nil, "", err
		}
		if resp.RCode == 2 { // SERVFAIL: z. B. kaputtes DNSSEC – CAs verweigern dann die Ausstellung
			return nil, n, fmt.Errorf("SERVFAIL für %s", n)
		}
		var recs []caaRecord
		for _, a := range resp.Answer {
			if a.Type == typeCAA {
				if c, ok := parseCAA(a.Data); ok {
					recs = append(recs, c)
				}
			}
		}
		if len(recs) > 0 {
			return recs, n, nil
		}
	}
	return nil, "", nil
}

// splitIssue zerlegt "ca.example; key=value; ..." (RFC 8659 §4.2) in Issuer-Domain und Parameter.
func splitIssue(v string) (string, map[string]string) {
	parts := strings.Split(v, ";")
	params := map[string]string{}
	for _, p := range parts[1:] {
		if k, val, ok := strings.Cut(strings.TrimSpace(p), "="); ok {
			params[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(val)
		}
	}
	return strings.ToLower(strings.TrimSpace(parts[0])), params
}

// CheckCAA bewertet, ob issuer für name ausstellen darf. Wildcards ("*.x") prüfen issuewild, sonst issue.
func CheckCAA(ctx context.Context, server, name, issuer string) Result {
	wildcard := strings.HasPrefix(name, "*.")
	host := strings.TrimPrefix(strings.ToLower(name), "*.")
	recs, owner, err := relevantCAA(ctx, server, host)
	if err != nil {
		return Result{Check: "caa", Status: Fail, Code: "caa_lookup_failed", Args: map[string]string{"name": host, "error": err.Error()}}
	}
	suggest := map[string]string{"name": host, "record": fmt.Sprintf(`%s. CAA 0 issue "%s; validationmethods=dns-01"`, host, orDefault(issuer, "letsencrypt.org"))}
	if len(recs) == 0 {
		return Result{Check: "caa", Status: Warn, Code: "caa_none", Args: suggest}
	}
	for _, r := range recs {
		if r.Critical && !slices.Contains([]string{"issue", "issuewild", "iodef", "issuemail", "issuevmc"}, r.Tag) {
			return Result{Check: "caa", Status: Fail, Code: "caa_critical", Args: map[string]string{"name": owner, "tag": r.Tag}}
		}
	}
	tag := "issue"
	if wildcard && slices.ContainsFunc(recs, func(r caaRecord) bool { return r.Tag == "issuewild" }) {
		tag = "issuewild"
	}
	var values []string
	for _, r := range recs {
		if r.Tag == tag {
			values = append(values, r.Value)
		}
	}
	if len(values) == 0 { // nur iodef o. ä.: keine Einschränkung
		return Result{Check: "caa", Status: Warn, Code: "caa_none", Args: suggest}
	}
	if issuer == "" {
		return Result{Check: "caa", Status: Warn, Code: "caa_issuer_unknown", Args: map[string]string{"name": owner, "values": strings.Join(values, " | ")}}
	}
	for _, v := range values {
		dom, params := splitIssue(v)
		if dom != issuer {
			continue
		}
		if m, ok := params["validationmethods"]; ok && !slices.Contains(strings.Split(m, ","), "dns-01") {
			return Result{Check: "caa", Status: Fail, Code: "caa_method", Args: map[string]string{"name": owner, "methods": m}}
		}
		return Result{Check: "caa", Status: OK, Code: "caa_allowed", Args: map[string]string{"name": owner, "issuer": issuer, "tag": tag}}
	}
	return Result{Check: "caa", Status: Fail, Code: "caa_forbidden", Args: map[string]string{"name": owner, "issuer": issuer, "tag": tag, "values": strings.Join(values, " | ")}}
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// CheckDNSSEC meldet, ob der Resolver die Antwort per DNSSEC validiert hat (AD-Bit). Aussagekräftig nur mit
// einem validierenden Resolver, deshalb höchstens eine Warnung.
func CheckDNSSEC(ctx context.Context, server, name string) Result {
	host := strings.TrimPrefix(strings.ToLower(name), "*.")
	resp, err := query(ctx, server, host, typeSOA, true)
	if err != nil {
		return Result{Check: "dnssec", Status: Warn, Code: "dns_error", Args: map[string]string{"name": host, "error": err.Error()}}
	}
	if resp.AD {
		return Result{Check: "dnssec", Status: OK, Code: "dnssec_ok", Args: map[string]string{"name": host}}
	}
	return Result{Check: "dnssec", Status: Warn, Code: "dnssec_none", Args: map[string]string{"name": host}}
}

// zoneOf ermittelt die Zone (Besitzer des SOA) über die Antwort- oder Autoritätssektion. Manche Resolver (z. B.
// Dockers 127.0.0.11) liefern bei NXDOMAIN keine Autoritätssektion; dann Label für Label nach oben fragen.
func zoneOf(ctx context.Context, server, host string) (string, error) {
	var lastErr error
	for name := host; name != ""; {
		resp, err := query(ctx, server, name, typeSOA, true)
		if err == nil {
			for _, r := range append(resp.Answer, resp.Authority...) {
				if r.Type == typeSOA {
					return r.Name, nil
				}
			}
		} else {
			lastErr = err
		}
		_, parent, ok := strings.Cut(name, ".")
		if !ok || !strings.Contains(parent, ".") {
			break // nicht bis zur TLD hochfragen
		}
		name = parent
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", fmt.Errorf("keine Zone für %s gefunden", host)
}

func soaSerial(r rr) (uint32, bool) {
	_, o, err := readName(r.msg, r.off) // MNAME
	if err != nil {
		return 0, false
	}
	_, o, err = readName(r.msg, o) // RNAME
	if err != nil || o+4 > len(r.msg) {
		return 0, false
	}
	return binary.BigEndian.Uint32(r.msg[o:]), true
}

type nameserver struct{ name, addr string }

// authoritative liefert Zone und autoritative Nameserver (mit Adresse) von host; failed sind nicht auflösbare Server.
func authoritative(ctx context.Context, server, host string) (string, []nameserver, []string, error) {
	zone, err := zoneOf(ctx, server, host)
	if err != nil {
		return "", nil, nil, err
	}
	resp, err := query(ctx, server, zone, typeNS, true)
	if err != nil {
		return zone, nil, nil, err
	}
	var out []nameserver
	var failed []string
	for _, a := range resp.Answer {
		if a.Type != typeNS {
			continue
		}
		ns, _, err := readName(a.msg, a.off)
		if err != nil {
			continue
		}
		addrs, err := net.DefaultResolver.LookupHost(ctx, ns)
		if err != nil || len(addrs) == 0 {
			failed = append(failed, ns)
			continue
		}
		out = append(out, nameserver{ns, net.JoinHostPort(addrs[0], "53")})
	}
	return zone, out, failed, nil
}

// CheckNameservers fragt jeden autoritativen Nameserver der Zone direkt nach der SOA-Seriennummer: Abweichungen
// heissen, dass eine Änderung (z. B. der _acme-challenge-TXT) noch nicht überall angekommen ist.
func CheckNameservers(ctx context.Context, server, name string) Result {
	host := strings.TrimPrefix(strings.ToLower(name), "*.")
	zone, nss, failed, err := authoritative(ctx, server, host)
	if err != nil {
		return Result{Check: "ns", Status: Warn, Code: "dns_error", Args: map[string]string{"name": orDefault(zone, host), "error": err.Error()}}
	}
	serials := map[string]uint32{}
	for _, ns := range nss {
		r, err := query(ctx, ns.addr, zone, typeSOA, false)
		if err != nil || len(r.Answer) == 0 {
			failed = append(failed, ns.name)
			continue
		}
		if s, ok := soaSerial(r.Answer[0]); ok {
			serials[ns.name] = s
		}
	}
	if len(serials) == 0 {
		return Result{Check: "ns", Status: Warn, Code: "ns_unreachable", Args: map[string]string{"zone": zone, "servers": strings.Join(failed, ", ")}}
	}
	var list []string
	distinct := map[uint32]bool{}
	for ns, s := range serials {
		list = append(list, fmt.Sprintf("%s=%d", ns, s))
		distinct[s] = true
	}
	slices.Sort(list)
	args := map[string]string{"zone": zone, "serials": strings.Join(list, ", ")}
	if len(distinct) > 1 || len(failed) > 0 {
		args["servers"] = strings.Join(failed, ", ")
		return Result{Check: "ns", Status: Warn, Code: "ns_mismatch", Args: args}
	}
	args["count"] = fmt.Sprint(len(serials))
	return Result{Check: "ns", Status: OK, Code: "ns_ok", Args: args}
}

// txtStrings fügt die Zeichenketten einer TXT-RDATA zusammen (RFC 1035 §3.3.14).
func txtStrings(data []byte) string {
	var b strings.Builder
	for i := 0; i < len(data); {
		l := int(data[i])
		if i+1+l > len(data) {
			break
		}
		b.Write(data[i+1 : i+1+l])
		i += 1 + l
	}
	return b.String()
}

// TXTVisible fragt jeden autoritativen Nameserver der Zone von record direkt nach value – so sieht es auch die CA.
// Lassen sich die Nameserver nicht ermitteln, entscheidet der rekursive server. Liefert gefragte und fehlende Server.
func TXTVisible(ctx context.Context, server, record, value string) (servers, missing []string) {
	record = strings.TrimSuffix(strings.ToLower(record), ".")
	_, nss, failed, err := authoritative(ctx, server, record)
	recursive := false
	if err != nil || len(nss) == 0 {
		nss, failed, recursive = []nameserver{{server, server}}, nil, true
	}
	missing = append(missing, failed...)
	servers = append(servers, failed...)
	for _, ns := range nss {
		servers = append(servers, ns.name)
		r, err := query(ctx, ns.addr, record, typeTXT, recursive)
		found := false
		if err == nil {
			for _, a := range r.Answer {
				if a.Type == typeTXT && txtStrings(a.Data) == value {
					found = true
				}
			}
		}
		if !found {
			missing = append(missing, ns.name)
		}
	}
	return servers, missing
}

// Run führt alle Prüfungen für einen Namen aus.
func Run(ctx context.Context, server, name, issuer string) []Result {
	return []Result{CheckCAA(ctx, server, name, issuer), CheckDNSSEC(ctx, server, name), CheckNameservers(ctx, server, name)}
}

// Server liefert den DNS-Server für Prüfungen: den konfigurierten (host[:port]) oder den des Systems.
func Server(configured string) (string, error) {
	configured = strings.TrimSpace(configured)
	if configured == "" {
		return SystemResolver()
	}
	if _, _, err := net.SplitHostPort(configured); err != nil {
		return net.JoinHostPort(configured, "53"), nil
	}
	return configured, nil
}

// Forbidden liefert das erste CAA-Ergebnis, das dem Aussteller die Ausstellung für einen der Namen verbietet.
// Nicht auflösbare Namen blockieren nicht – das entscheidet dann die CA selbst.
func Forbidden(ctx context.Context, server, issuer string, names []string) *Result {
	if issuer == "" {
		return nil
	}
	for _, n := range names {
		if r := CheckCAA(ctx, server, n, issuer); r.Status == Fail && r.Code != "caa_lookup_failed" {
			r.Args["checked"] = n
			return &r
		}
	}
	return nil
}
