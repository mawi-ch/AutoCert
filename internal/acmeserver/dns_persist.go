package acmeserver

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/dnspersist"
)

// persistIssuer is the issuer domain name of this server (draft-ietf-acme-dns-persist-03 §3.1): the lowercase host
// of the server URL. An IP address or a single-label name cannot be one, so dns-persist-01 is then not offered.
func (s *Server) persistIssuer() string {
	u, err := url.Parse(s.baseURL)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if net.ParseIP(host) != nil || !strings.Contains(host, ".") || len(host) > 253 || !validACMEDNSIdentifier(host) {
		return ""
	}
	return host
}

// persistOffered: only the internal CA validates itself; the public proxy relies on the public CA.
func (s *Server) persistOffered(caSlug string) bool {
	return !strings.HasPrefix(caSlug, "public:") && s.persistIssuer() != ""
}

// setPersistDomain reads the challenge response: {} or {"ancestorDomain": "<R>"} (§6). R must be a whole-label proper
// suffix of the identifier; the first accepted response fixes R. A non-empty result is the malformed-error detail.
func (s *Server) setPersistDomain(az *acmeAuthz, payload []byte) string {
	var body struct {
		AncestorDomain *string `json:"ancestorDomain"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		return "the challenge response must be a JSON object"
	}
	ident := dnspersist.Normalize(strings.TrimPrefix(az.Identifier.Value, "*."))
	r := ident
	if body.AncestorDomain != nil {
		r = *body.AncestorDomain
		// Section 6.2: lowercase A-label without trailing dot, strictly fewer labels; single labels are public suffixes.
		if r != dnspersist.Normalize(r) || !strings.Contains(r, ".") || !strings.HasSuffix(ident, "."+r) || !validACMEDNSIdentifier(r) {
			return "ancestorDomain must be a parent domain of the identifier"
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if az.PersistR != "" && az.PersistR != r {
		return "ancestorDomain cannot change after the first challenge response"
	}
	az.PersistR = r
	return ""
}

// validatePersist looks up _validation-persist.<R> and accepts a record of this issuer that names the account through
// the hashed URI for R or the "*" opt-out, over the current and all earlier account keys (§4.1, §4.3). policy=wildcard
// is required for wildcard identifiers and for an ancestor domain (§5.1, §6). The order may not outlive persistUntil.
func (s *Server) validatePersist(ctx context.Context, req *jwsRequest, order *acmeOrderSession, az *acmeAuthz) (status, reason string) {
	ident := dnspersist.Normalize(strings.TrimPrefix(az.Identifier.Value, "*."))
	s.mu.Lock()
	r := az.PersistR
	s.mu.Unlock()
	if r == "" {
		r = ident
	}
	wildcard := strings.HasPrefix(az.Identifier.Value, "*.") || r != ident
	thumbs := []string{req.thumbprint}
	if stored, err := s.repo.FindACMEServerAccount(req.acc.ID); err == nil {
		for i := len(stored.PreviousThumbprints) - 1; i >= 0; i-- { // newest first (§4.3.1 SHOULD)
			thumbs = append(thumbs, stored.PreviousThumbprints[i])
		}
	}
	prefix := s.base(order.CASlug) + "/account-hash/"
	acctURL := s.base(order.CASlug) + "/acct/" + req.acc.ID
	var uris []string
	for _, th := range thumbs {
		uris = append(uris, dnspersist.AccountURI(prefix, r, th, acctURL), dnspersist.AccountURI(prefix, "*", th, acctURL))
	}
	name := dnspersist.RecordName(r)
	txts, err := s.lookupTXT(ctx, name)
	if err != nil {
		return "invalid", "dns-persist-01: " + name + " cannot be resolved: " + err.Error()
	}
	ok, until := dnspersist.Valid(txts, []string{s.persistIssuer()}, uris, wildcard, s.now())
	if !ok {
		return "invalid", "dns-persist-01: no matching record at " + name
	}
	if until != nil {
		s.mu.Lock()
		if until.Before(order.Expires) {
			order.Expires = *until
		}
		s.mu.Unlock()
	}
	return "valid", ""
}
