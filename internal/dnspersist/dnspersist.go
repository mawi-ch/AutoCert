// Package dnspersist implements the persistent DNS TXT validation of draft-ietf-acme-dns-persist-03
// ("dns-persist-01"): the hashed account URI, the record syntax and the record check shared by client and server.
package dnspersist

import (
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"strings"
	"time"
)

// ChallengeType is the ACME challenge type.
const ChallengeType = "dns-persist-01"

// RecordName is the TXT owner name for a domain (§3.3): _validation-persist.<domain without "*.">.
func RecordName(domain string) string {
	return "_validation-persist." + Normalize(strings.TrimPrefix(domain, "*."))
}

// Normalize applies the -03 canonicalization: ASCII lowercase, no trailing dot.
func Normalize(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}

// AccountURI computes the hashed account URI (§4.1 item 3):
// <prefix>sha-256/base64url(SHA-256(len(domain) || domain || jwkThumbprint || accountURL)).
// domain "*" is the domain-independent opt-out; jwkThumbprint is the 43-character base64url RFC 7638 thumbprint.
func AccountURI(prefix, domain, jwkThumbprint, accountURL string) string {
	if domain != "*" {
		domain = Normalize(domain)
	}
	h := sha256.New()
	h.Write([]byte{byte(len(domain))})
	h.Write([]byte(domain))
	h.Write([]byte(jwkThumbprint))
	h.Write([]byte(accountURL))
	return prefix + "sha-256/" + base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// Record is one parsed TXT value (RFC 8659 §4.2 issue-value syntax).
type Record struct {
	Issuer       string
	AccountURI   string
	Wildcard     bool
	PersistUntil *time.Time
}

// Parse reads "issuer; accounturi=…; policy=wildcard; persistUntil=…". Parameter names are case-insensitive, a
// repeated known parameter or an invalid persistUntil makes the record malformed, unknown parameters are ignored.
func Parse(txt string) (Record, bool) {
	parts := strings.Split(txt, ";")
	rec := Record{Issuer: strings.TrimSpace(parts[0])}
	seen := map[string]bool{}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "accounturi", "policy", "persistuntil":
			if seen[k] {
				return Record{}, false
			}
			seen[k] = true
		}
		switch k {
		case "accounturi":
			rec.AccountURI = v
		case "policy":
			rec.Wildcard = strings.EqualFold(v, "wildcard")
		case "persistuntil":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 || strings.TrimLeft(v, "0123456789") != "" {
				return Record{}, false
			}
			t := time.Unix(n, 0)
			rec.PersistUntil = &t
		}
	}
	if rec.Issuer == "" || rec.AccountURI == "" {
		return Record{}, false
	}
	return rec, true
}

// Valid checks the TXT values of RecordName against issuer names and account URIs (§4.3). Records are evaluated one
// by one and never combined; any single matching record suffices. wildcard is true for wildcard authorizations.
// until is the latest persistUntil of the matching records (nil: one of them has none); the authorization must not
// outlive it (§4.1).
func Valid(txts, issuers, accountURIs []string, wildcard bool, now time.Time) (ok bool, until *time.Time) {
	for _, txt := range txts {
		rec, parsed := Parse(txt)
		if !parsed || !contains(issuers, rec.Issuer) || !contains(accountURIs, rec.AccountURI) {
			continue
		}
		if wildcard && !rec.Wildcard {
			continue
		}
		if rec.PersistUntil != nil && now.After(*rec.PersistUntil) {
			continue
		}
		switch {
		case !ok:
			ok, until = true, rec.PersistUntil
		case until != nil && (rec.PersistUntil == nil || rec.PersistUntil.After(*until)):
			until = rec.PersistUntil
		}
	}
	return ok, until
}

// Value builds the TXT value a client publishes once.
func Value(issuer, accountURI string, wildcard bool) string {
	v := issuer + "; accounturi=" + accountURI
	if wildcard {
		v += "; policy=wildcard"
	}
	return v
}

// contains uses exact comparison (Simple String Comparison, RFC 3986 §6.2.1).
func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
