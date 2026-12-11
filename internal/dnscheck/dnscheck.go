// Package dnscheck checks DNS prerequisites for certificates: CAA (RFC 8659/8657), DNSSEC status of the resolver
// and consistent authoritative name servers. Results carry a code for the translated texts of the UI.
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

// Result: Check is caa, dnssec or ns; Code selects the text in the UI, Args fills its placeholders.
type Result struct {
	Check  string            `json:"check"`
	Status Status            `json:"status"`
	Code   string            `json:"code"`
	Args   map[string]string `json:"args,omitempty"`
}

// caaIssuers maps known ACME directories to their CAA identifier (directory host suffix -> issuer domain).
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

// IssuerForDirectory returns the CAA identifier of the CA behind an ACME directory URL ("" = unknown).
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

// relevantCAA looks for the relevant CAA RRset: first the name itself, then each parent level (RFC 8659 §3).
// The recursive resolver follows CNAMEs, so CAA records in the answer count regardless of the owner name.
func relevantCAA(ctx context.Context, server, name string) ([]caaRecord, string, error) {
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	for i := range labels {
		n := strings.Join(labels[i:], ".")
		resp, err := query(ctx, server, n, typeCAA, true)
		if err != nil {
			return nil, "", err
		}
		if resp.RCode == 2 { // SERVFAIL: e.g. broken DNSSEC – CAs then refuse to issue
			return nil, n, fmt.Errorf("SERVFAIL for %s", n)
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

// splitIssue splits "ca.example; key=value; ..." (RFC 8659 §4.2) into issuer domain and parameters.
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

// CheckCAA evaluates whether issuer may issue for name. Wildcards ("*.x") check issuewild, otherwise issue.
func CheckCAA(ctx context.Context, server, name, issuer string) Result {
	var issuers []string
	if strings.TrimSpace(issuer) != "" {
		issuers = []string{issuer}
	}
	return CheckCAAMany(ctx, server, name, issuers)
}

// CheckCAAMany evaluates whether any of the CA's CAA identities may issue for name.
func CheckCAAMany(ctx context.Context, server, name string, issuers []string) Result {
	return CheckCAAManyWithAccount(ctx, server, name, issuers, "")
}

// CheckCAAManyWithAccount evaluates CAA records including optional RFC 8657 accounturi restriction.
func CheckCAAManyWithAccount(ctx context.Context, server, name string, issuers []string, accountURI string) Result {
	wildcard := strings.HasPrefix(name, "*.")
	host := strings.TrimPrefix(strings.ToLower(name), "*.")
	recs, owner, err := relevantCAA(ctx, server, host)
	if err != nil {
		return Result{Check: "caa", Status: Fail, Code: "caa_lookup_failed", Args: map[string]string{"name": host, "error": err.Error()}}
	}
	var cleanIssuers []string
	for _, iss := range issuers {
		if iss = strings.ToLower(strings.TrimSpace(iss)); iss != "" {
			cleanIssuers = append(cleanIssuers, iss)
		}
	}
	primaryIssuer := ""
	if len(cleanIssuers) > 0 {
		primaryIssuer = cleanIssuers[0]
	}
	suggest := map[string]string{"name": host, "record": fmt.Sprintf(`%s. CAA 0 issue "%s; validationmethods=dns-01"`, host, orDefault(primaryIssuer, "letsencrypt.org"))}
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
	if len(values) == 0 { // only iodef or similar: no restriction
		return Result{Check: "caa", Status: Warn, Code: "caa_none", Args: suggest}
	}
	if len(cleanIssuers) == 0 {
		return Result{Check: "caa", Status: Warn, Code: "caa_issuer_unknown", Args: map[string]string{"name": owner, "values": strings.Join(values, " | ")}}
	}
	methodMismatch := ""
	accountMismatch := ""
	cleanAccountURI := strings.TrimSpace(accountURI)
	for _, v := range values {
		dom, params := splitIssue(v)
		if !slices.Contains(cleanIssuers, dom) {
			continue
		}
		if m, ok := params["validationmethods"]; ok {
			allowed := false
			for _, tok := range strings.Split(m, ",") {
				if strings.EqualFold(strings.TrimSpace(tok), "dns-01") {
					allowed = true
					break
				}
			}
			if !allowed {
				methodMismatch = m
				continue
			}
		}
		if acc, ok := params["accounturi"]; ok && cleanAccountURI != "" && !strings.EqualFold(acc, cleanAccountURI) {
			accountMismatch = acc
			continue
		}
		return Result{Check: "caa", Status: OK, Code: "caa_allowed", Args: map[string]string{"name": owner, "issuer": dom, "tag": tag}}
	}
	if accountMismatch != "" {
		return Result{Check: "caa", Status: Fail, Code: "caa_accounturi", Args: map[string]string{"name": owner, "account": accountMismatch}}
	}
	if methodMismatch != "" {
		return Result{Check: "caa", Status: Fail, Code: "caa_method", Args: map[string]string{"name": owner, "methods": methodMismatch}}
	}
	return Result{Check: "caa", Status: Fail, Code: "caa_forbidden", Args: map[string]string{"name": owner, "issuer": strings.Join(cleanIssuers, "/"), "tag": tag, "values": strings.Join(values, " | ")}}
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// CheckDNSSEC reports whether the resolver validated the answer via DNSSEC (AD bit) or failed validation (SERVFAIL).
func CheckDNSSEC(ctx context.Context, server, name string) Result {
	host := strings.TrimPrefix(strings.ToLower(name), "*.")
	resp, err := query(ctx, server, host, typeSOA, true)
	if err != nil {
		return Result{Check: "dnssec", Status: Warn, Code: "dns_error", Args: map[string]string{"name": host, "error": err.Error()}}
	}
	if resp.RCode == 2 {
		return Result{Check: "dnssec", Status: Fail, Code: "dnssec_servfail", Args: map[string]string{"name": host}}
	}
	if resp.AD {
		return Result{Check: "dnssec", Status: OK, Code: "dnssec_ok", Args: map[string]string{"name": host}}
	}
	return Result{Check: "dnssec", Status: Warn, Code: "dnssec_none", Args: map[string]string{"name": host}}
}

// zoneOf determines the zone (owner of the SOA) via the answer or authority section. Some resolvers (e.g.
// Docker's 127.0.0.11) return no authority section for NXDOMAIN; then ask upwards label by label.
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
			break // do not ask up to the TLD
		}
		name = parent
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", fmt.Errorf("no zone found for %s", host)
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

type nameserver struct {
	name  string
	addrs []string
}

func lookupNSAddrs(ctx context.Context, server, ns string) []string {
	var ips []string
	for _, qt := range []uint16{typeA, typeAAAA} {
		if resp, err := query(ctx, server, ns, qt, true); err == nil && resp.RCode == 0 {
			for _, a := range resp.Answer {
				if a.Type == typeA && len(a.Data) == net.IPv4len {
					ips = append(ips, net.JoinHostPort(net.IP(a.Data).String(), "53"))
				} else if a.Type == typeAAAA && len(a.Data) == net.IPv6len {
					ips = append(ips, net.JoinHostPort(net.IP(a.Data).String(), "53"))
				}
			}
		}
	}
	if len(ips) > 0 {
		return ips
	}
	if hosts, err := net.DefaultResolver.LookupHost(ctx, ns); err == nil {
		for _, h := range hosts {
			ips = append(ips, net.JoinHostPort(h, "53"))
		}
	}
	return ips
}

// authoritative returns the zone and authoritative name servers (with all resolved A/AAAA addresses) of host.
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
		addrs := lookupNSAddrs(ctx, server, ns)
		if len(addrs) == 0 {
			failed = append(failed, ns)
			continue
		}
		out = append(out, nameserver{ns, addrs})
	}
	return zone, out, failed, nil
}

// CheckNameservers asks every authoritative name server of the zone directly for the SOA serial: differences
// mean that a change (e.g. the _acme-challenge TXT) has not arrived everywhere yet.
func CheckNameservers(ctx context.Context, server, name string) Result {
	host := strings.TrimPrefix(strings.ToLower(name), "*.")
	zone, nss, failed, err := authoritative(ctx, server, host)
	if err != nil {
		return Result{Check: "ns", Status: Warn, Code: "dns_error", Args: map[string]string{"name": orDefault(zone, host), "error": err.Error()}}
	}
	serials := map[string]uint32{}
	for _, ns := range nss {
		var queried bool
		for _, addr := range ns.addrs {
			r, err := queryWithGuard(ctx, addr, zone, typeSOA, false, true)
			if err == nil && len(r.Answer) > 0 {
				if s, ok := soaSerial(r.Answer[0]); ok {
					serials[ns.name] = s
					queried = true
					break
				}
			}
		}
		if !queried {
			failed = append(failed, ns.name)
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

// txtStrings joins the character strings of a TXT RDATA (RFC 1035 §3.3.14).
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

// txtContains follows CNAMEs up to depth 5 to verify TXT propagation even across CNAME delegation.
func txtContains(ctx context.Context, addr, recursiveServer, record, value string, recursive, blockLoopback bool, depth int) bool {
	if depth > 5 {
		return false
	}
	r, err := queryWithGuard(ctx, addr, record, typeTXT, recursive, blockLoopback)
	if err != nil {
		return false
	}
	var cnames []string
	for _, a := range r.Answer {
		if a.Type == typeTXT && txtStrings(a.Data) == value {
			return true
		}
		if a.Type == typeCNAME {
			if target, _, nErr := readName(a.msg, a.off); nErr == nil && target != "" {
				cnames = append(cnames, target)
			}
		}
	}
	for _, target := range cnames {
		// Same-server recursive lookup handles external CNAME targets cleanly; authoritative queries also check local CNAMEs.
		nextAddr, nextRec, nextBlock := addr, recursive, blockLoopback
		if !recursive && recursiveServer != "" {
			if txtContains(ctx, addr, recursiveServer, target, value, false, blockLoopback, depth+1) {
				return true
			}
			nextAddr, nextRec, nextBlock = recursiveServer, true, false
		}
		if txtContains(ctx, nextAddr, recursiveServer, target, value, nextRec, nextBlock, depth+1) {
			return true
		}
	}
	return false
}

// TXTVisible asks every authoritative name server of the zone of record directly for value – the way the CA sees it.
// If the name servers cannot be determined, the recursive server decides. Returns the queried and the missing servers.
func TXTVisible(ctx context.Context, server, record, value string) (servers, missing []string) {
	record = strings.TrimSuffix(strings.ToLower(record), ".")
	_, nss, failed, err := authoritative(ctx, server, record)
	recursive := false
	if err != nil || len(nss) == 0 {
		nss, failed, recursive = []nameserver{{server, []string{server}}}, nil, true
	}
	missing = append(missing, failed...)
	servers = append(servers, failed...)
	for _, ns := range nss {
		servers = append(servers, ns.name)
		found := false
		for _, addr := range ns.addrs {
			if txtContains(ctx, addr, server, record, value, recursive, !recursive, 0) {
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, ns.name)
		}
	}
	return servers, missing
}

// Run performs all checks for a name.
func Run(ctx context.Context, server, name, issuer string) []Result {
	return []Result{CheckCAA(ctx, server, name, issuer), CheckDNSSEC(ctx, server, name), CheckNameservers(ctx, server, name)}
}

// Server returns the DNS server for checks: the configured one (host[:port]) or the system's.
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

// Forbidden returns the first CAA result that forbids the issuer from issuing for one of the names.
// Names that cannot be resolved do not block – the CA itself decides then.
func Forbidden(ctx context.Context, server, issuer string, names []string) *Result {
	if strings.TrimSpace(issuer) == "" {
		return nil
	}
	return ForbiddenAny(ctx, server, []string{issuer}, names)
}

// ForbiddenAny returns the first CAA result that forbids all of the given CAA identities for any of the names.
func ForbiddenAny(ctx context.Context, server string, issuers []string, names []string) *Result {
	return ForbiddenAnyWithAccount(ctx, server, issuers, names, "")
}

// ForbiddenAnyWithAccount returns the first CAA result that forbids issuance for any name, enforcing RFC 8657 accounturi and treating DNSSEC SERVFAIL as blocking.
func ForbiddenAnyWithAccount(ctx context.Context, server string, issuers []string, names []string, accountURI string) *Result {
	if len(issuers) == 0 {
		return nil
	}
	for _, n := range names {
		r := CheckCAAManyWithAccount(ctx, server, n, issuers, accountURI)
		if r.Status == Fail && (r.Code != "caa_lookup_failed" || strings.Contains(r.Args["error"], "SERVFAIL")) {
			if r.Args == nil {
				r.Args = map[string]string{}
			}
			r.Args["checked"] = n
			return &r
		}
	}
	return nil
}
