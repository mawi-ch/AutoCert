package acmeclient

import (
	"context"
	"crypto/ecdsa"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/dnscheck"
	"github.com/mawi-ch/AutoCert/internal/dnspersist"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// acmeChallenge is a challenge object of an authorization (RFC 8555 §8); the issuer names belong to dns-persist-01.
type acmeChallenge struct {
	Type                    string   `json:"type"`
	URL                     string   `json:"url"`
	Token                   string   `json:"token"`
	IssuerDomainNames       []string `json:"issuerDomainNames"`   // draft-ietf-acme-dns-persist-02 and later
	IssuerDomainNamesDraft1 []string `json:"issuer-domain-names"` // draft -01
}

// tryDNSPersist uses dns-persist-01 when the CA offers it and the persistent record is already published; it then
// returns the challenge URL to respond to. Otherwise it logs the record to set once and returns "" (dns-01 follows).
// The draft is recognised by the challenge object: issuerDomainNames (-02/-03) needs the hashed account URI from the
// directory's accountHashPrefix, issuer-domain-names (-01) the plain account URL.
func (m *Manager) tryDNSPersist(ctx context.Context, subject string, dir *acmeDirectory, ident string, wildcard bool, chs []acmeChallenge, pub *ecdsa.PublicKey, accountURL string) (string, error) {
	var ch *acmeChallenge
	for i := range chs {
		if chs[i].Type == dnspersist.ChallengeType {
			ch = &chs[i]
		}
	}
	if ch == nil {
		return "", nil
	}
	domain := strings.TrimPrefix(ident, "*.")
	var issuers, uris []string
	switch {
	case len(ch.IssuerDomainNames) > 0:
		if !validHashPrefix(dir.Meta.AccountHashPrefix) { // §4.1: without a usable prefix dns-persist-01 is unavailable
			return "", nil
		}
		thumb, err := ComputeECDSAJWKThumbprint(pub)
		if err != nil {
			return "", err
		}
		issuers = ch.IssuerDomainNames
		uris = []string{
			dnspersist.AccountURI(dir.Meta.AccountHashPrefix, domain, thumb, accountURL),
			dnspersist.AccountURI(dir.Meta.AccountHashPrefix, "*", thumb, accountURL),
		}
	case len(ch.IssuerDomainNamesDraft1) > 0:
		issuers, uris = ch.IssuerDomainNamesDraft1, []string{accountURL}
	default:
		return "", nil
	}
	record := dnspersist.RecordName(domain)
	if txts, err := persistTXT(ctx, m, record); err == nil {
		if ok, _ := dnspersist.Valid(txts, issuers, uris, wildcard, time.Now()); ok {
			step(ctx, subject, "persist_found", map[string]string{"record": record, "name": ident})
			return ch.URL, nil
		}
	}
	step(ctx, subject, "persist_hint", map[string]string{"record": record, "value": dnspersist.Value(issuers[0], uris[0], wildcard), "name": ident})
	return "", nil
}

// validHashPrefix applies the character check of §4.1 before a hashed URI is built: printable ASCII without
// whitespace, ";" (RFC 8659 value octets), backslash or double quote.
func validHashPrefix(p string) bool {
	if p == "" {
		return false
	}
	for _, c := range p {
		if c <= 0x20 || c >= 0x7f || c == ';' || c == '\\' || c == '"' {
			return false
		}
	}
	return true
}

// persistTXT reads the persistent record through the configured DNS server; replaceable in tests.
var persistTXT = func(ctx context.Context, m *Manager, record string) ([]string, error) {
	srv, err := dnscheck.Server(m.repo.GetSystemSettings(store.SystemRuntimeSettings{}).DNSServerFor(record))
	if err != nil {
		return nil, err
	}
	return dnscheck.LookupTXT(ctx, srv, record)
}
