package api

import (
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/mawi-ch/AutoCert/internal/store"
)

// Input validation for CAs and certificates. Every function returns an i18n key with arguments, empty = valid.

var (
	slugRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	countryRe  = regexp.MustCompile(`^[A-Z]{2}$`)
	keyAlgs    = map[string]bool{"ECDSA-P256": true, "ECDSA-P384": true, "Ed25519": true, "RSA-2048": true, "RSA-4096": true}
	caKeyAlgs  = map[string]bool{"ECDSA-P256": true, "ECDSA-P384": true, "Ed25519": true, "RSA-4096": true}
	caPurposes = map[string]bool{"": true, "general": true, "tls_server": true, "tls_client_ad": true, "code_signing": true}
	hostLabel  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	maxLeafDay = 397
)

type invalid struct {
	key  string
	args []any
}

func bad(key string, args ...any) *invalid { return &invalid{key, args} }

// validHostname checks a DNS name; wildcard allows "*." as the first label.
func validHostname(name string, wildcard bool) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if wildcard {
		name = strings.TrimPrefix(name, "*.")
	}
	if name == "" || len(name) > 253 {
		return false
	}
	for _, l := range strings.Split(name, ".") {
		if !hostLabel.MatchString(l) {
			return false
		}
	}
	return true
}

// validAliasDomain: empty or a full DNS name with at least one dot (catches e.g. user names filled in by the
// browser like "admin", which would write the TXT to a place the CA never queries).
func validAliasDomain(alias string) bool {
	return alias == "" || (strings.Contains(alias, ".") && validHostname(alias, false))
}

// validDNSServer: host or host:port (IP or DNS name).
func validDNSServer(s string) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, port = strings.Trim(s, "[]"), "53"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return false
	}
	return net.ParseIP(host) != nil || validHostname(host, false)
}

// validateDNSZoneServers returns the first invalid entry (empty = all valid); at most 50 zones.
func validateDNSZoneServers(global string, zones []store.DNSZoneServer) string {
	if g := strings.TrimSpace(global); g != "" && !validDNSServer(g) {
		return g
	}
	if len(zones) > 50 {
		return fmt.Sprintf("%d > 50", len(zones))
	}
	for _, z := range zones {
		if !validHostname(strings.TrimSpace(z.Zone), false) || !validDNSServer(strings.TrimSpace(z.Server)) {
			return z.Zone + " → " + z.Server
		}
	}
	return ""
}

// redundantWithWildcard returns a pair of names where one name is already covered by the wildcard of the request
// (*.x covers y.x); Let's Encrypt rejects such orders.
func redundantWithWildcard(names []string) (wild, name string) {
	for _, w := range names {
		w = strings.ToLower(strings.TrimSpace(w))
		if !strings.HasPrefix(w, "*.") {
			continue
		}
		for _, n := range names {
			n = strings.ToLower(strings.TrimSpace(n))
			if _, parent, ok := strings.Cut(n, "."); ok && !strings.HasPrefix(n, "*.") && parent == w[2:] {
				return w, n
			}
		}
	}
	return "", ""
}

// validateCASubject checks the slug (globally unique because it is part of the ACME URL), names, country and algorithm.
func (p *Platform) validateCASubject(slug, cn, org, ou, country, locality, keyAlg string, orgRequired bool) *invalid {
	switch {
	case !slugRe.MatchString(slug):
		return bad("msg.api.slug_invalid", slug)
	case strings.TrimSpace(cn) == "" || utf8.RuneCountInString(cn) > 64:
		return bad("msg.api.field_length", "Common Name", 1, 64)
	case orgRequired && strings.TrimSpace(org) == "", utf8.RuneCountInString(org) > 64:
		return bad("msg.api.field_length", "Organisation", 1, 64)
	case utf8.RuneCountInString(ou) > 64:
		return bad("msg.api.field_length", "OU", 0, 64)
	case utf8.RuneCountInString(locality) > 128:
		return bad("msg.api.field_length", "Locality", 0, 128)
	case country != "" && !countryRe.MatchString(country):
		return bad("msg.api.country_invalid", country)
	case !caKeyAlgs[keyAlg]:
		return bad("msg.api.key_algorithm_invalid", keyAlg)
	}
	if _, err := p.Repo.GetCABySlugUnauthenticated(slug); err == nil {
		return bad("msg.api.slug_taken", slug)
	}
	return nil
}

func validateRange(field string, v, lo, hi int) *invalid {
	if v != 0 && (v < lo || v > hi) {
		return bad("msg.api.range_invalid", field, lo, hi)
	}
	return nil
}

// validateSANs checks DNS, IP and e-mail SANs instead of silently dropping invalid ones.
func validateSANs(dns, ips, emails []string) *invalid {
	for _, d := range dns {
		if !validHostname(strings.TrimSpace(d), true) {
			return bad("msg.api.san_invalid", d)
		}
	}
	for _, ip := range ips {
		if net.ParseIP(strings.TrimSpace(ip)) == nil {
			return bad("msg.api.san_invalid", ip)
		}
	}
	for _, e := range emails {
		a, err := mail.ParseAddress(strings.TrimSpace(e))
		if err != nil || a.Address != strings.TrimSpace(e) || !validHostname(e[strings.LastIndex(e, "@")+1:], false) {
			return bad("msg.api.san_invalid", e)
		}
	}
	return nil
}

// validatePermittedDomains: name constraints of the sub-CA (RFC 5280 §4.2.1.10), optionally with a leading dot.
func validatePermittedDomains(in []string) *invalid {
	for _, d := range in {
		if !validHostname(strings.TrimPrefix(strings.TrimSpace(d), "."), false) {
			return bad("msg.api.san_invalid", d)
		}
	}
	return nil
}

func validateCIDRsList(in []string) *invalid {
	for _, c := range in {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(c)); err != nil {
			return bad("msg.api.san_invalid", c)
		}
	}
	return nil
}

func validatePermittedEmails(in []string) *invalid {
	for _, em := range in {
		s := strings.TrimSpace(em)
		if s == "" {
			continue
		}
		if strings.Contains(s, "@") {
			a, err := mail.ParseAddress(s)
			if err != nil || a.Address != s || !validHostname(s[strings.LastIndex(s, "@")+1:], false) {
				return bad("msg.api.san_invalid", em)
			}
		} else if !validHostname(strings.TrimPrefix(s, "."), false) {
			return bad("msg.api.san_invalid", em)
		}
	}
	return nil
}

func validateSubCAPurpose(purpose string) *invalid {
	p := strings.ToLower(strings.TrimSpace(purpose))
	if !caPurposes[p] {
		return bad("msg.api.subca_purpose_invalid", purpose)
	}
	return nil
}

func validateLeafSubject(name, org, ou, country, locality, owner, notes string) *invalid {
	switch {
	case utf8.RuneCountInString(name) > 128:
		return bad("msg.api.field_length", "Name", 1, 128)
	case utf8.RuneCountInString(org) > 64:
		return bad("msg.api.field_length", "Organisation", 0, 64)
	case utf8.RuneCountInString(ou) > 64:
		return bad("msg.api.field_length", "OU", 0, 64)
	case country != "" && !countryRe.MatchString(country):
		return bad("msg.api.country_invalid", country)
	case utf8.RuneCountInString(locality) > 128:
		return bad("msg.api.field_length", "Locality", 0, 128)
	case utf8.RuneCountInString(owner) > 200 || utf8.RuneCountInString(notes) > 2000:
		return bad("msg.api.cert_metadata_too_long")
	}
	return nil
}

// profiles are the profiles of pki.signEndEntity (empty = tls_server).
var profiles = map[string]bool{"": true, "tls_server": true, "tls_client": true, "tls_server_client": true,
	"domain_controller": true, "nps_radius": true, "exchange_mail": true, "code_signing": true}

// failInvalid responds 400 with the translated message; true if the input was invalid.
func (p *Platform) failInvalid(w http.ResponseWriter, r *http.Request, checks ...*invalid) bool {
	for _, c := range checks {
		if c != nil {
			p.fail(w, r, http.StatusBadRequest, c.key, c.args...)
			return true
		}
	}
	return false
}
