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

// Eingabeprüfung für CAs und Zertifikate. Jede Funktion liefert einen i18n-Schlüssel samt Argumenten, leer = gültig.

var (
	slugRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	countryRe  = regexp.MustCompile(`^[A-Z]{2}$`)
	keyAlgs    = map[string]bool{"ECDSA-P256": true, "ECDSA-P384": true, "RSA-2048": true, "RSA-4096": true}
	hostLabel  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	maxLeafDay = 825 // Apple-Grenze für TLS-Serverzertifikate, auch privater CAs
)

type invalid struct {
	key  string
	args []any
}

func bad(key string, args ...any) *invalid { return &invalid{key, args} }

// validHostname prüft einen DNS-Namen; wildcard erlaubt "*." als erstes Label.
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

// validAliasDomain: leer oder ein voller DNS-Name mit mindestens einem Punkt (fängt z. B. vom Browser eingefüllte
// Benutzernamen wie "admin" ab, die den TXT an einen Ort schreiben, den die CA nie abfragt).
func validAliasDomain(alias string) bool {
	return alias == "" || (strings.Contains(alias, ".") && validHostname(alias, false))
}

// validDNSServer: host oder host:port (IP oder DNS-Name).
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

// validateDNSZoneServers liefert den ersten ungültigen Eintrag (leer = alles gültig); höchstens 50 Zonen.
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

// redundantWithWildcard liefert ein Namenspaar, bei dem ein Name schon vom Wildcard der Anfrage abgedeckt ist
// (*.x deckt y.x ab); Let's Encrypt lehnt solche Orders ab.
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

// validateCASubject prüft Slug (global eindeutig, weil er in der ACME-URL steht), Namen, Land und Algorithmus.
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
	case !keyAlgs[keyAlg]:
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

// validateSANs prüft DNS-, IP- und E-Mail-SANs, statt ungültige still zu verwerfen.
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

// validatePermittedDomains: Namensbeschränkungen der Sub-CA (RFC 5280 §4.2.1.10), optional mit führendem Punkt.
func validatePermittedDomains(in []string) *invalid {
	for _, d := range in {
		if !validHostname(strings.TrimPrefix(strings.TrimSpace(d), "."), false) {
			return bad("msg.api.san_invalid", d)
		}
	}
	return nil
}

// profiles sind die Profile von pki.signEndEntity (leer = tls_server).
var profiles = map[string]bool{"": true, "tls_server": true, "tls_client": true, "tls_server_client": true,
	"domain_controller": true, "nps_radius": true, "exchange_mail": true, "code_signing": true}

// failInvalid antwortet 400 mit der übersetzten Meldung; true, wenn die Eingabe ungültig war.
func (p *Platform) failInvalid(w http.ResponseWriter, r *http.Request, checks ...*invalid) bool {
	for _, c := range checks {
		if c != nil {
			p.fail(w, r, http.StatusBadRequest, c.key, c.args...)
			return true
		}
	}
	return false
}
