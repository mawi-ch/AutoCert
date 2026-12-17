package acmeserver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/dnspersist"
	"github.com/mawi-ch/AutoCert/internal/netguard"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// Server implements an RFC 8555 compliant internal ACME server (certbot, lego, acme.sh, win-acme, Synology)
// and the public ACME proxy. Accounts are bound to their key via JWS. Access is either via EAB token
// or – if the source allows it – without EAB through a policy of domains and source networks.
type Server struct {
	baseURL       string
	repo          *store.Repository
	vault         *acrypto.EnvelopeVault
	pki           *pki.Engine
	audit         *audit.Logger
	publicProxyFn func(ctx context.Context, tenantID, dnsProviderID, acmeAccountID string, csr *x509.CertificateRequest) (string, error)
	onRevokeFn    func(ctx context.Context, caID string)
	// fetchHTTP01 returns the content of http://<domain>/.well-known/acme-challenge/<token>; replaceable in tests.
	fetchHTTP01 func(ctx context.Context, domain, token string) (string, error)
	// lookupTXT returns the TXT records of a name for dns-01; replaceable in tests.
	lookupTXT func(ctx context.Context, name string) ([]string, error)
	// probeTLSALPN01 returns the certificate presented for tls-alpn-01; replaceable in tests.
	probeTLSALPN01 func(ctx context.Context, domain string) (*x509.Certificate, error)
	now            func() time.Time

	mu             sync.Mutex
	nonces         map[string]time.Time
	nonceLastSweep time.Time
	accounts       map[string]*acmeAccountSession
	orders         map[string]*acmeOrderSession
	authzs         map[string]*acmeAuthz
	issuedAt       map[string][]time.Time // per-account hourly issuance rate tracker
}

const (
	maxACMENonces       = 20000
	maxACMEOrders       = 10000
	maxACMEIdents       = 100
	defaultCertsPerHour = 60
)

// acmeAccountSession is an account with a parsed key; persisted as store.ACMEServerAccount,
// s.accounts is only the cache.
type acmeAccountSession struct {
	ID          string
	TenantID    string
	CASlug      string
	EABKID      string // empty = account without EAB (policy of the source)
	Key         crypto.PublicKey
	Thumbprint  string
	Contact     []string
	Deactivated bool
}

type acmeOrderSession struct {
	ID             string
	AccountID      string
	CASlug         string
	Status         string // pending, ready, processing, valid, invalid
	Identifiers    []acmeIdentifier
	AuthzIDs       []string
	CertPEM        string
	Expires        time.Time
	ReplacesCertID string // RFC 9773 §5: certificate this order replaces (internal CA only)
}

type acmeAuthz struct {
	ID          string
	OrderID     string
	Identifier  acmeIdentifier
	Token       string // http-01
	DNSToken    string // dns-01 (own token per challenge, RFC 8555 §8)
	ALPNToken   string // tls-alpn-01 (RFC 8737)
	PersistR    string // dns-persist-01: validated domain (identifier or ancestorDomain), fixed by the first POST
	Status      string // pending, valid, invalid
	Tried       string // challenge type that was validated
	Error       string // reason when invalid (RFC 8555 §8: error in the challenge object)
	ValidatedAt time.Time
}

const (
	challHTTP01    = "http-01"
	challDNS01     = "dns-01"
	challTLSALPN01 = "tls-alpn-01"
	challPersist   = dnspersist.ChallengeType // draft-ietf-acme-dns-persist-03
)

type acmeIdentifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// acmeSource is the target of an ACME URL: an active sub-CA or a DNS provider of the public proxy.
type acmeSource struct {
	slug     string
	tenantID string
	id       string // Sub-CA or DNS provider ID
	proxy    bool
	open     *store.ACMEOpenAccess
}

// accountPolicy is what an account may do right now – always fresh from the token or source so revocation applies immediately.
type accountPolicy struct {
	domains         []string
	cidrs           []string
	preauth         bool
	allowWildcards  bool
	maxCertsPerHour int
	acmeAccountID   string
}

// EABTokenOptions configures optional hardening limits for an EAB token.
type EABTokenOptions struct {
	AllowWildcards  bool
	MaxCertsPerHour int
	ExpiresAt       *time.Time
	ACMEAccountID   string
}

func NewServer(baseURL string, repo *store.Repository, vault *acrypto.EnvelopeVault, pkiEngine *pki.Engine, auditLog *audit.Logger) *Server {
	return &Server{
		baseURL:        strings.TrimRight(baseURL, "/"),
		repo:           repo,
		vault:          vault,
		pki:            pkiEngine,
		audit:          auditLog,
		fetchHTTP01:    fetchHTTP01,
		lookupTXT:      lookupTXTVia(repo),
		probeTLSALPN01: probeTLSALPN01,
		now:            time.Now,
		nonces:         make(map[string]time.Time),
		accounts:       make(map[string]*acmeAccountSession),
		orders:         make(map[string]*acmeOrderSession),
		authzs:         make(map[string]*acmeAuthz),
		issuedAt:       make(map[string][]time.Time),
	}
}

// SetPublicProxyFunc registers the DNS-01 callback for /acme/public/{dnsProviderID}/directory.
func (s *Server) SetPublicProxyFunc(fn func(ctx context.Context, tenantID, dnsProviderID, acmeAccountID string, csr *x509.CertificateRequest) (string, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.publicProxyFn = fn
}

// SetOnRevokeFunc registers a callback invoked after internal ACME certificate revocation (e.g. CRL refresh & publish).
func (s *Server) SetOnRevokeFunc(fn func(ctx context.Context, caID string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onRevokeFn = fn
}

// CreateEABProvisionerTokenWithOptions creates an EAB token (KID + base64url HMAC) for exactly one source: a sub-CA
// (subCAID) or the public proxy of a DNS provider (dnsProviderID), bound to domains and source networks, with
// explicit wildcard, quota and expiry policy.
func (s *Server) CreateEABProvisionerTokenWithOptions(scope store.AccessScope, tenantID, subCAID, dnsProviderID, description string, allowedDomains, allowedCIDRs []string, allowPreauth bool, opts EABTokenOptions) (*store.EABToken, string, error) {
	tenant, err := s.repo.GetTenant(scope, tenantID)
	if err != nil {
		return nil, "", err
	}
	if len(allowedDomains) == 0 {
		return nil, "", errors.New("EAB policy requires at least one allowed domain or wildcard")
	}
	if (subCAID == "") == (dnsProviderID == "") {
		return nil, "", errors.New("EAB token needs exactly one target: sub-CA or DNS provider")
	}

	rawHMAC := make([]byte, 32)
	kidBytes := make([]byte, 12)
	if _, err := rand.Read(rawHMAC); err != nil {
		return nil, "", err
	}
	if _, err := rand.Read(kidBytes); err != nil {
		return nil, "", err
	}
	kid := "eab-" + hex.EncodeToString(kidBytes)
	hmacB64 := base64.RawURLEncoding.EncodeToString(rawHMAC)

	tokID := store.NewUUID()
	sealedHMAC, err := s.vault.SealTenantSecret(tenantID, tenant.WrappedDEK, "acme_eab", tokID, rawHMAC)
	if err != nil {
		return nil, "", err
	}

	tok := &store.EABToken{
		ID:                 tokID,
		TenantID:           tenantID,
		IssuingCAID:        subCAID,
		DNSProviderID:      dnsProviderID,
		ACMEAccountID:      opts.ACMEAccountID,
		Description:        description,
		KID:                kid,
		HMACSecretSealed:   sealedHMAC,
		AllowedDomains:     allowedDomains,
		AllowedSourceCIDRs: allowedCIDRs,
		AllowPreauthorized: allowPreauth,
		AllowWildcards:     opts.AllowWildcards,
		MaxCertsPerHour:    opts.MaxCertsPerHour,
		ExpiresAt:          opts.ExpiresAt,
	}
	if err := s.repo.SaveEABToken(scope, tok); err != nil {
		return nil, "", err
	}
	return tok, hmacB64, nil
}

// IssueNonce returns a fresh Replay-Nonce for ACME HTTP responses (e.g. external 429 rate-limiters).
func (s *Server) IssueNonce() string { return s.issueNonce() }

// ServeHTTP serves all RFC 8555 ACME routes under /acme/{caSlug}/... and /acme/public/{dnsProviderID}/...
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", s.issueNonce())
	w.Header().Set("Cache-Control", "no-store")

	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/acme/"), "/"), "/")
	if len(parts) < 2 {
		writeACMEError(w, http.StatusNotFound, "malformed", "invalid ACME endpoint path")
		return
	}
	caSlug := parts[0]
	if caSlug == "public" {
		if len(parts) < 3 {
			writeACMEError(w, http.StatusNotFound, "malformed", "invalid public ACME proxy path (/acme/public/{dnsProviderID}/...)")
			return
		}
		caSlug = "public:" + parts[1]
		parts = parts[1:]
	}
	action, id, subAction := parts[1], "", ""
	if len(parts) >= 3 {
		id = parts[2]
	}
	if len(parts) >= 4 {
		subAction = parts[3]
	}

	src, e := s.source(caSlug)
	if e != nil {
		fail(w, e)
		return
	}
	if action != "directory" {
		w.Header().Add("Link", fmt.Sprintf("<%s/directory>;rel=\"index\"", s.base(src.slug)))
	}
	switch action {
	case "directory":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeACMEError(w, http.StatusMethodNotAllowed, "malformed", "directory requires GET or HEAD")
			return
		}
		s.handleDirectory(w, src)
	case "new-nonce":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeACMEError(w, http.StatusMethodNotAllowed, "malformed", "new-nonce requires GET or HEAD")
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusNoContent)
		}
	case "new-account":
		s.handleNewAccount(w, r, src)
	case "new-order":
		s.handleNewOrder(w, r, src)
	case "revoke-cert":
		s.handleRevokeCert(w, r, src)
	case "key-change":
		s.handleKeyChange(w, r, src)
	case "renewal-info":
		s.handleRenewalInfo(w, r, src, id)
	case "acct", "order", "authz", "chall", "finalize", "cert":
		if id == "" {
			writeACMEError(w, http.StatusNotFound, "malformed", "resource ID missing")
			return
		}
		s.handleResource(w, r, src, action, id, subAction)
	default:
		writeACMEError(w, http.StatusNotFound, "malformed", "unknown ACME resource")
	}
}

// source resolves an ACME URL to its source; only active sub-CAs or existing DNS providers with the module enabled.
func (s *Server) source(caSlug string) (*acmeSource, *acmeErr) {
	if dpID, ok := strings.CutPrefix(caSlug, "public:"); ok {
		if !s.repo.IsPublicACMEEnabled() {
			return nil, newErr(http.StatusServiceUnavailable, "serverInternal", "public ACME module is disabled")
		}
		dp, err := s.repo.GetDNSProvider(store.AccessScope{IsSuperAdmin: true}, dpID)
		if err != nil {
			return nil, newErr(http.StatusNotFound, "malformed", "DNS provider not found")
		}
		return &acmeSource{slug: caSlug, tenantID: dp.TenantID, id: dp.ID, proxy: true, open: dp.ACMEOpenAccess}, nil
	}
	if !s.repo.IsInternalPKIEnabled() {
		return nil, newErr(http.StatusServiceUnavailable, "serverInternal", "internal PKI module is disabled")
	}
	ca, err := s.repo.GetCABySlugUnauthenticated(caSlug)
	if err != nil || ca.Status != "active" {
		return nil, newErr(http.StatusNotFound, "malformed", "sub-CA not found or not active")
	}
	return &acmeSource{slug: caSlug, tenantID: ca.TenantID, id: ca.ID, open: ca.ACMEOpenAccess}, nil
}

func (s *Server) handleDirectory(w http.ResponseWriter, src *acmeSource) {
	prefix := s.base(src.slug)
	dir := map[string]any{
		"newNonce":   prefix + "/new-nonce",
		"newAccount": prefix + "/new-account",
		"newOrder":   prefix + "/new-order",
		"revokeCert": prefix + "/revoke-cert",
		"keyChange":  prefix + "/key-change",
		"meta": map[string]any{
			"externalAccountRequired": src.open == nil,
			"website":                 s.baseURL,
		},
	}
	if !src.proxy {
		dir["renewalInfo"] = prefix + "/renewal-info" // RFC 9773 §3
		if iss := s.persistIssuer(); iss != "" {
			// draft-ietf-acme-dns-persist-03 §3.2: issuer names and hash prefix for pre-provisioned records
			meta := dir["meta"].(map[string]any)
			meta["issuerDomainNames"] = []string{iss}
			meta["accountHashPrefix"] = prefix + "/account-hash/"
		}
	}
	writeJSON(w, http.StatusOK, dir)
}

type eabJWS struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

func (s *Server) handleNewAccount(w http.ResponseWriter, r *http.Request, src *acmeSource) {
	req, e := s.readJWS(w, r, src.slug, true)
	if e != nil {
		fail(w, e)
		return
	}
	var body struct {
		OnlyReturnExisting     bool     `json:"onlyReturnExisting"`
		Contact                []string `json:"contact"`
		ExternalAccountBinding *eabJWS  `json:"externalAccountBinding"`
	}
	if err := json.Unmarshal(req.payload, &body); err != nil {
		writeACMEError(w, http.StatusBadRequest, "malformed", "invalid account JSON")
		return
	}

	// RFC 8555 §7.3.1: same key under the same source → existing account.
	var existing *acmeAccountSession
	if stored, ok := s.repo.FindACMEServerAccountByKey(src.slug, req.thumbprint); ok {
		existing = s.loadAccount(stored.ID)
	}
	if existing != nil {
		s.mu.Lock()
		deactivated := existing.Deactivated
		s.mu.Unlock()
		if deactivated {
			writeACMEError(w, http.StatusUnauthorized, "unauthorized", "account has been deactivated")
			return
		}
		if _, e := s.policy(existing, src, r); e != nil {
			fail(w, e)
			return
		}
		w.Header().Set("Location", s.base(src.slug)+"/acct/"+existing.ID)
		writeJSON(w, http.StatusOK, s.accountJSON(existing))
		return
	}
	if body.OnlyReturnExisting {
		writeACMEError(w, http.StatusBadRequest, "accountDoesNotExist", "no account for this key")
		return
	}

	acc := &acmeAccountSession{ID: store.NewUUID(), TenantID: src.tenantID, CASlug: src.slug, Key: req.key, Thumbprint: req.thumbprint, Contact: body.Contact}
	var eabTok *store.EABToken
	if body.ExternalAccountBinding != nil {
		tok, e := s.verifyEAB(r, src, req, body.ExternalAccountBinding)
		if e != nil {
			fail(w, e)
			return
		}
		acc.EABKID = tok.KID
		eabTok = tok
	} else if src.open == nil {
		writeACMEError(w, http.StatusUnauthorized, "externalAccountRequired", "this source requires an EAB token")
		return
	}
	if _, e := s.policy(acc, src, r); e != nil {
		fail(w, e)
		return
	}

	if err := s.repo.SaveACMEServerAccount(store.AccessScope{IsSuperAdmin: true, Actor: "internal-acme"}, &store.ACMEServerAccount{
		ID: acc.ID, TenantID: acc.TenantID, CASlug: acc.CASlug, EABKID: acc.EABKID, JWK: req.jwkRaw, Thumbprint: acc.Thumbprint, Contact: acc.Contact,
	}); err != nil {
		writeACMEError(w, http.StatusInternalServerError, "serverInternal", "account could not be saved")
		return
	}
	if eabTok != nil && eabTok.BoundAccountThumbprint == "" {
		eabTok.BoundAccountThumbprint = req.thumbprint
		_ = s.repo.SaveEABToken(store.AccessScope{IsSuperAdmin: true, Actor: "internal-acme"}, eabTok)
	}
	s.mu.Lock()
	s.accounts[acc.ID] = acc
	s.mu.Unlock()
	s.audit.Record(acc.TenantID, "acme-client", r.RemoteAddr, "acme.account_created", "acme_account", acc.ID, map[string]any{
		"eab_used": acc.EABKID != "",
		"ca":       src.slug,
	})
	w.Header().Set("Location", s.base(src.slug)+"/acct/"+acc.ID)
	writeJSON(w, http.StatusCreated, s.accountJSON(acc))
}

// verifyEAB checks the EAB per RFC 8555 §7.3.4: the token belongs to the source, is valid, the HMAC matches
// and the embedded key is the account key.
func (s *Server) verifyEAB(r *http.Request, src *acmeSource, req *jwsRequest, eab *eabJWS) (*store.EABToken, *acmeErr) {
	unauth := func(msg string) *acmeErr { return newErr(http.StatusUnauthorized, "unauthorized", msg) }
	protRaw, err := base64.RawURLEncoding.DecodeString(eab.Protected)
	if err != nil {
		return nil, unauth("invalid EAB header")
	}
	var h struct{ Alg, KID, URL, Nonce string }
	if json.Unmarshal(protRaw, &h) != nil || h.KID == "" || h.URL == "" || h.Nonce != "" {
		return nil, unauth("EAB header incomplete or contains forbidden nonce")
	}
	var macHash func() hash.Hash
	switch h.Alg {
	case "HS256":
		macHash = sha256.New
	case "HS384":
		macHash = sha512.New384
	case "HS512":
		macHash = sha512.New
	default:
		return nil, newErr(http.StatusBadRequest, "badSignatureAlgorithm", fmt.Sprintf("unsupported EAB algorithm %q", h.Alg))
	}
	if canonicalHTTPURL(h.URL) != canonicalHTTPURL(req.url) || !s.urlMatches(h.URL, r) {
		return nil, unauth("EAB URL does not match request URL")
	}
	tok, err := s.repo.FindEABByKID(h.KID)
	if err != nil || tok.TenantID != src.tenantID || !tokenTargets(tok, src) {
		return nil, newErr(http.StatusUnauthorized, "unauthorized", "EAB token unknown or issued for another source")
	}
	if tok.ExpiresAt != nil && s.now().After(*tok.ExpiresAt) {
		return nil, unauth("EAB token has expired")
	}
	if tok.BoundAccountThumbprint != "" && tok.BoundAccountThumbprint != req.thumbprint {
		return nil, unauth("EAB token is already bound to another ACME account")
	}
	payload, err := base64.RawURLEncoding.DecodeString(eab.Payload)
	if err != nil {
		return nil, unauth("invalid EAB payload")
	}
	if _, thumb, err := parseJWK(payload); err != nil || thumb != req.thumbprint {
		return nil, unauth("EAB binds a different key than the account")
	}
	tenant, err := s.repo.GetTenant(store.AccessScope{IsSuperAdmin: true}, tok.TenantID)
	if err != nil {
		return nil, newErr(http.StatusInternalServerError, "serverInternal", "tenant context invalid")
	}
	rawHMAC, err := s.vault.OpenTenantSecret(tok.TenantID, tenant.WrappedDEK, "acme_eab", tok.ID, tok.HMACSecretSealed)
	if err != nil {
		return nil, newErr(http.StatusInternalServerError, "serverInternal", "EAB key check failed")
	}
	mac := hmac.New(macHash, rawHMAC)
	mac.Write([]byte(eab.Protected + "." + eab.Payload))
	acrypto.ZeroBytes(rawHMAC)
	gotSig, sigErr := base64.RawURLEncoding.DecodeString(eab.Signature)
	if sigErr != nil || !hmac.Equal(mac.Sum(nil), gotSig) {
		return nil, unauth("invalid EAB HMAC signature")
	}
	return tok, nil
}

func tokenTargets(tok *store.EABToken, src *acmeSource) bool {
	if src.proxy {
		return tok.DNSProviderID == src.id
	}
	return tok.DNSProviderID == "" && tok.IssuingCAID == src.id
}

// policy returns the current permissions of an account and checks the source IP of the request.
func (s *Server) policy(acc *acmeAccountSession, src *acmeSource, r *http.Request) (*accountPolicy, *acmeErr) {
	var p accountPolicy
	if acc.EABKID != "" {
		tok, err := s.repo.FindEABByKID(acc.EABKID)
		if err != nil || (tok.ExpiresAt != nil && s.now().After(*tok.ExpiresAt)) {
			return nil, newErr(http.StatusUnauthorized, "unauthorized", "the account's EAB token was revoked or has expired")
		}
		p = accountPolicy{
			domains:         tok.AllowedDomains,
			cidrs:           tok.AllowedSourceCIDRs,
			preauth:         tok.AllowPreauthorized,
			allowWildcards:  tok.AllowWildcards,
			maxCertsPerHour: tok.MaxCertsPerHour,
			acmeAccountID:   tok.ACMEAccountID,
		}
	} else {
		if src.open == nil {
			return nil, newErr(http.StatusUnauthorized, "externalAccountRequired", "access without EAB is disabled for this source")
		}
		p = accountPolicy{
			domains:        src.open.AllowedDomains,
			cidrs:          src.open.AllowedCIDRs,
			allowWildcards: src.open.AllowWildcards,
		}
	}
	if p.maxCertsPerHour <= 0 {
		p.maxCertsPerHour = defaultCertsPerHour
	}
	// With the proxy the public CA validates via DNS-01 – internally there is no pre-authorization without EAB permission.
	p.preauth = p.preauth || src.proxy
	if len(p.domains) == 0 {
		return nil, newErr(http.StatusForbidden, "unauthorized", "no allowed domains configured")
	}
	if len(p.cidrs) > 0 && !matchCIDRStrings(auth.ExtractRemoteIP(r), p.cidrs) {
		return nil, newErr(http.StatusForbidden, "unauthorized", "source IP is not allowed for this account")
	}
	return &p, nil
}

func (s *Server) handleNewOrder(w http.ResponseWriter, r *http.Request, src *acmeSource) {
	req, e := s.readJWS(w, r, src.slug, false)
	if e != nil {
		fail(w, e)
		return
	}
	pol, e := s.policy(req.acc, src, r)
	if e != nil {
		fail(w, e)
		return
	}
	var body struct {
		Identifiers []acmeIdentifier `json:"identifiers"`
		Replaces    string           `json:"replaces"` // RFC 9773 §5
	}
	if err := json.Unmarshal(req.payload, &body); err != nil || len(body.Identifiers) == 0 {
		writeACMEError(w, http.StatusBadRequest, "malformed", "no identifiers given in the order")
		return
	}
	if len(body.Identifiers) > maxACMEIdents {
		writeACMEError(w, http.StatusBadRequest, "malformed", "too many identifiers in order")
		return
	}
	for i, ident := range body.Identifiers {
		fqdn := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ident.Value)), ".")
		body.Identifiers[i].Value = fqdn
		if ident.Type != "dns" {
			writeACMEError(w, http.StatusBadRequest, "unsupportedIdentifier", "only DNS identifiers are supported")
			return
		}
		if !validACMEDNSIdentifier(fqdn) {
			writeACMEError(w, http.StatusBadRequest, "rejectedIdentifier", fmt.Sprintf("invalid DNS identifier %q", fqdn))
			return
		}
		if strings.HasPrefix(fqdn, "*.") && !pol.allowWildcards {
			writeACMEError(w, http.StatusBadRequest, "rejectedIdentifier", fmt.Sprintf("wildcard certificate %q is not allowed by the policy", fqdn))
			return
		}
		if !MatchesDomainPolicy(fqdn, pol.domains) {
			writeACMEError(w, http.StatusBadRequest, "rejectedIdentifier", fmt.Sprintf("domain %q is not allowed by the policy", fqdn))
			return
		}
	}

	replaces, e := s.checkReplaces(src, body.Replaces, body.Identifiers)
	if e != nil {
		fail(w, e)
		return
	}
	now := s.now().UTC()
	order := &acmeOrderSession{
		ID:          store.NewUUID(),
		AccountID:   req.acc.ID,
		CASlug:      src.slug,
		Status:      "pending",
		Identifiers: body.Identifiers,
		Expires:     now.Add(24 * time.Hour),
	}
	order.ReplacesCertID = replaces
	authzStatus := "pending"
	if pol.preauth {
		authzStatus, order.Status = "valid", "ready"
	}
	s.mu.Lock()
	s.pruneLocked(now)
	if len(s.orders) >= maxACMEOrders {
		s.mu.Unlock()
		writeACMEError(w, http.StatusTooManyRequests, "rateLimited", "too many pending ACME orders")
		return
	}
	for _, ident := range body.Identifiers {
		a := &acmeAuthz{ID: store.NewUUID(), OrderID: order.ID, Identifier: ident, Token: newToken(), DNSToken: newToken(), ALPNToken: newToken(), Status: authzStatus}
		s.authzs[a.ID] = a
		order.AuthzIDs = append(order.AuthzIDs, a.ID)
	}
	s.orders[order.ID] = order
	out := s.orderJSONLocked(order)
	s.mu.Unlock()

	w.Header().Set("Location", s.base(src.slug)+"/order/"+order.ID)
	writeJSON(w, http.StatusCreated, out)
}

// handleResource serves all POST-as-GET and action resources; each belongs to exactly one account.
func (s *Server) handleResource(w http.ResponseWriter, r *http.Request, src *acmeSource, action, id, subAction string) {
	req, e := s.readJWS(w, r, src.slug, false)
	if e != nil {
		fail(w, e)
		return
	}
	pol, pe := s.policy(req.acc, src, r)
	if pe != nil {
		fail(w, pe)
		return
	}
	notFound := func() { writeACMEError(w, http.StatusNotFound, "malformed", "resource does not exist") }

	if action == "acct" {
		if id != req.acc.ID {
			writeACMEError(w, http.StatusUnauthorized, "unauthorized", "foreign account")
			return
		}
		if subAction == "orders" {
			base := s.base(src.slug)
			s.mu.Lock()
			urls := make([]string, 0)
			for _, o := range s.orders {
				if o.AccountID == req.acc.ID && o.CASlug == src.slug {
					urls = append(urls, base+"/order/"+o.ID)
				}
			}
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"orders": urls})
			return
		}
		if subAction != "" {
			notFound()
			return
		}
		if len(req.payload) > 0 {
			var upd struct {
				Status  string   `json:"status"`
				Contact []string `json:"contact"`
			}
			if err := json.Unmarshal(req.payload, &upd); err != nil {
				writeACMEError(w, http.StatusBadRequest, "malformed", "invalid account update JSON")
				return
			}
			if upd.Status != "" && upd.Status != "valid" && upd.Status != "deactivated" {
				writeACMEError(w, http.StatusBadRequest, "malformed", "invalid account status")
				return
			}
			changed := upd.Contact != nil || upd.Status == "deactivated"
			// req.acc is the cached account shared by parallel requests: change it only under s.mu.
			s.mu.Lock()
			if upd.Contact != nil {
				req.acc.Contact = upd.Contact
			}
			if upd.Status == "deactivated" {
				req.acc.Deactivated = true
			}
			contact, deactivated := req.acc.Contact, req.acc.Deactivated
			s.mu.Unlock()
			if changed {
				if stored, err := s.repo.FindACMEServerAccount(req.acc.ID); err == nil {
					stored.Contact = contact
					stored.Deactivated = deactivated
					_ = s.repo.SaveACMEServerAccount(store.AccessScope{IsSuperAdmin: true, Actor: "internal-acme"}, stored)
				}
			}
		}
		writeJSON(w, http.StatusOK, s.accountJSON(req.acc))
		return
	}

	// Challenge URLs are chall/<authz-id>.<type>; without a type http-01 (older URLs).
	challType := challHTTP01
	if action == "chall" {
		if aid, t, ok := strings.Cut(id, "."); ok {
			id, challType = aid, t
		}
		if challType != challHTTP01 && challType != challDNS01 && challType != challTLSALPN01 && (challType != challPersist || !s.persistOffered(src.slug)) {
			notFound()
			return
		}
	}
	s.mu.Lock()
	var order *acmeOrderSession
	var az *acmeAuthz
	if action == "authz" || action == "chall" {
		if az = s.authzs[id]; az != nil {
			order = s.orders[az.OrderID]
		}
	} else {
		order = s.orders[id]
	}
	s.mu.Unlock()
	if order == nil || order.AccountID != req.acc.ID {
		notFound()
		return
	}

	switch action {
	case "order":
		s.mu.Lock()
		st := order.Status
		out := s.orderJSONLocked(order)
		s.mu.Unlock()
		if st == "pending" || st == "processing" {
			w.Header().Set("Retry-After", "2")
		}
		writeJSON(w, http.StatusOK, out)
	case "authz":
		s.mu.Lock()
		st := az.Status
		out := s.authzJSONLocked(az)
		s.mu.Unlock()
		if st == "pending" {
			w.Header().Set("Retry-After", "2")
		}
		writeJSON(w, http.StatusOK, out)
	case "chall":
		if !offers(az, challType) {
			writeACMEError(w, http.StatusBadRequest, "malformed", "challenge type not offered for this authz")
			return
		}
		// RFC 8555 §6.3 / §7.5.1: only trigger validation when payload != nil ({});
		// POST-as-GET (empty payload) inspects the current challenge status without burning pending authz.
		if req.payload != nil && challType == challPersist {
			if msg := s.setPersistDomain(az, req.payload); msg != "" {
				writeACMEError(w, http.StatusBadRequest, "malformed", msg)
				return
			}
		}
		if req.payload != nil {
			s.validateChallenge(r.Context(), req, order, az, challType, pol)
		}
		s.mu.Lock()
		st := az.Status
		out := s.challengeJSONLocked(az, challType)
		s.mu.Unlock()
		if st == "pending" {
			w.Header().Set("Retry-After", "2")
		}
		w.Header().Add("Link", fmt.Sprintf("<%s/authz/%s>;rel=\"up\"", s.base(src.slug), az.ID))
		writeJSON(w, http.StatusOK, out)
	case "finalize":
		s.handleFinalize(w, r, src, req, order)
	case "cert":
		s.mu.Lock()
		pemData := order.CertPEM
		s.mu.Unlock()
		if pemData == "" {
			notFound()
			return
		}
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(pemData))
	}
}

// validateChallenge checks http-01 (RFC 8555 §8.3), dns-01 (§8.4) or tls-alpn-01 (RFC 8737 §3) synchronously; the client then polls the authz.
func (s *Server) validateChallenge(ctx context.Context, req *jwsRequest, order *acmeOrderSession, az *acmeAuthz, challType string, pol *accountPolicy) {
	now := s.now()
	s.mu.Lock()
	if now.After(order.Expires) {
		order.Status = "invalid"
		az.Status = "invalid"
		az.Error = "order expired"
		s.mu.Unlock()
		return
	}
	pending := az.Status == "pending"
	if pending {
		az.Status = "processing"
	}
	s.mu.Unlock()
	if !pending {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if pol != nil {
		ctx = context.WithValue(ctx, http01AllowedDomainsKey{}, pol.domains)
	}
	status, reason := "valid", ""
	if challType == challPersist {
		status, reason = s.validatePersist(ctx, req, order, az)
	} else if challType == challDNS01 {
		sum := sha256.Sum256([]byte(az.DNSToken + "." + req.thumbprint))
		want := base64.RawURLEncoding.EncodeToString(sum[:])
		name := "_acme-challenge." + strings.TrimPrefix(az.Identifier.Value, "*.")
		txts, err := s.lookupTXT(ctx, name)
		switch {
		case err != nil:
			status, reason = "invalid", "dns-01: "+name+" cannot be resolved: "+err.Error()
		case !slices.Contains(txts, want):
			status, reason = "invalid", "dns-01: no matching TXT record at "+name
		}
	} else if strings.HasPrefix(az.Identifier.Value, "*.") {
		status, reason = "invalid", challType+" does not support wildcard identifiers"
	} else if challType == challTLSALPN01 {
		cert, err := s.probeTLSALPN01(ctx, az.Identifier.Value)
		if err == nil {
			err = checkTLSALPN01Cert(cert, az.Identifier.Value, az.ALPNToken+"."+req.thumbprint)
		}
		if err != nil {
			status, reason = "invalid", err.Error()
		}
	} else {
		got, err := s.fetchHTTP01(ctx, az.Identifier.Value, az.Token)
		if err != nil {
			status, reason = "invalid", "http-01 not reachable: "+err.Error()
		} else if strings.TrimSpace(got) != az.Token+"."+req.thumbprint {
			status, reason = "invalid", "http-01 key authorization does not match"
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	az.Status, az.Error, az.Tried = status, reason, challType
	if status == "valid" {
		az.ValidatedAt = s.now().UTC()
	}
	if status == "invalid" {
		order.Status = "invalid"
		return
	}
	for _, id := range order.AuthzIDs {
		if a := s.authzs[id]; a == nil || a.Status != "valid" {
			return
		}
	}
	order.Status = "ready"
}

type http01AllowedDomainsKey struct{}

var http01Transport = &http.Transport{
	DialContext: netguard.Dialer(5*time.Second, netguard.Options{BlockLoopback: true}).DialContext,
}

func newHTTP01Client(allowedDomains []string) *http.Client {
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: http01Transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			port := req.URL.Port()
			if (req.URL.Scheme != "http" && req.URL.Scheme != "https") || (port != "" && port != "80" && port != "443") {
				return fmt.Errorf("redirect to %s not allowed (only http/https on port 80/443)", req.URL.Redacted())
			}
			if len(allowedDomains) > 0 && !MatchesDomainPolicy(req.URL.Hostname(), allowedDomains) {
				return fmt.Errorf("redirect host %q is not in allowed ACME policy domains", req.URL.Hostname())
			}
			return nil
		},
	}
}

func validACMEDNSIdentifier(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if strings.HasPrefix(s, "*.") {
		s = s[2:]
		if s == "" {
			return false
		}
	}
	if strings.ContainsAny(s, "*:?/#@ \t\r\n") {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func fetchHTTP01(ctx context.Context, domain, token string) (string, error) {
	if !validACMEDNSIdentifier(domain) || strings.HasPrefix(domain, "*.") {
		return "", errors.New("http-01: invalid domain identifier")
	}
	target := "http://" + domain + "/.well-known/acme-challenge/" + token
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "http" || u.Port() != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		u.Path != "/.well-known/acme-challenge/"+token {
		return "", errors.New("http-01: invalid challenge URL")
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	allowed, _ := ctx.Value(http01AllowedDomainsKey{}).([]string)
	resp, err := newHTTP01Client(allowed).Do(r)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("http-01: Status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	return string(b), err
}

func (s *Server) handleFinalize(w http.ResponseWriter, r *http.Request, src *acmeSource, req *jwsRequest, order *acmeOrderSession) {
	pol, e := s.policy(req.acc, src, r)
	if e != nil {
		fail(w, e)
		return
	}
	now := s.now()
	s.mu.Lock()
	expired := now.After(order.Expires)
	if expired {
		order.Status = "invalid"
	}
	s.mu.Unlock()
	if expired {
		writeACMEError(w, http.StatusForbidden, "malformed", "order has expired")
		return
	}
	var body struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(req.payload, &body); err != nil || body.CSR == "" {
		writeACMEError(w, http.StatusBadRequest, "badCSR", "CSR missing")
		return
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(body.CSR)
	if err != nil {
		writeACMEError(w, http.StatusBadRequest, "badCSR", "invalid base64url CSR")
		return
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err == nil {
		err = csr.CheckSignature()
	}
	if err != nil {
		writeACMEError(w, http.StatusBadRequest, "badCSR", err.Error())
		return
	}
	if msg := checkCSRKeyStrength(csr); msg != "" {
		writeACMEError(w, http.StatusBadRequest, "badCSR", msg)
		return
	}
	if msg := csrMatchesOrder(csr, order.Identifiers); msg != "" {
		writeACMEError(w, http.StatusBadRequest, "badCSR", msg)
		return
	}

	s.mu.Lock()
	if pol.maxCertsPerHour > 0 {
		cutoff := now.Add(-time.Hour)
		hist := s.issuedAt[req.acc.ID]
		kept := hist[:0]
		for _, t := range hist {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		s.issuedAt[req.acc.ID] = kept
		if len(kept) >= pol.maxCertsPerHour {
			s.mu.Unlock()
			writeACMEError(w, http.StatusTooManyRequests, "rateLimited", "hourly certificate issuance quota exceeded for this account")
			return
		}
	}
	status := order.Status
	if status == "ready" {
		order.Status = "processing"
		// Reserve the quota slot under the same lock as the check, so parallel finalizes cannot all pass it.
		s.issuedAt[req.acc.ID] = append(s.issuedAt[req.acc.ID], now)
	}
	s.mu.Unlock()
	if status != "ready" {
		writeACMEError(w, http.StatusForbidden, "orderNotReady", "order is not ready (status "+status+")")
		return
	}
	failProcessing := func() {
		s.mu.Lock()
		if order.Status == "processing" {
			order.Status = "invalid"
		}
		if i := slices.Index(s.issuedAt[req.acc.ID], now); i >= 0 { // release the reserved quota slot
			s.issuedAt[req.acc.ID] = slices.Delete(s.issuedAt[req.acc.ID], i, i+1)
		}
		s.mu.Unlock()
	}

	var chain, auditEntityID, auditCN, auditSerial string
	if src.proxy {
		s.mu.Lock()
		proxyFn := s.publicProxyFn
		s.mu.Unlock()
		if proxyFn == nil {
			failProcessing()
			writeACMEError(w, http.StatusServiceUnavailable, "serverInternal", "public ACME proxy handler not configured")
			return
		}
		c, pErr := proxyFn(r.Context(), req.acc.TenantID, src.id, pol.acmeAccountID, csr)
		if pErr != nil {
			failProcessing()
			writeACMEError(w, http.StatusBadGateway, "serverInternal", pErr.Error())
			return
		}
		chain, auditEntityID, auditCN, auditSerial = stripRootCertsFromPEMBundle(c), order.ID, csr.Subject.CommonName, "public-acme"
	} else {
		issued, err := s.pki.SignACMECSR(req.acc.TenantID, src.id, csr, 90)
		if err != nil {
			failProcessing()
			writeACMEError(w, http.StatusInternalServerError, "serverInternal", err.Error())
			return
		}
		if order.ReplacesCertID != "" {
			s.linkReplacement(order.ReplacesCertID, issued)
		}
		rawChain := strings.TrimRight(issued.CertPEM, "\r\n") + "\n" + strings.TrimLeft(issued.ChainPEM, "\r\n")
		chain, auditEntityID, auditCN, auditSerial = stripRootCertsFromPEMBundle(rawChain), issued.ID, issued.CommonName, issued.SerialNumber
	}

	s.mu.Lock()
	order.Status = "valid"
	order.CertPEM = chain
	out := s.orderJSONLocked(order)
	s.mu.Unlock()
	s.audit.Record(req.acc.TenantID, "acme-client", r.RemoteAddr, "acme.cert_issued", "certificate", auditEntityID, map[string]any{
		"cn":     auditCN,
		"serial": auditSerial,
	})
	w.Header().Set("Location", s.base(src.slug)+"/order/"+order.ID)
	writeJSON(w, http.StatusOK, out)
}

// handleRevokeCert implements RFC 8555 §7.6 certificate revocation (signed by account kid or certificate key jwk).
func (s *Server) handleRevokeCert(w http.ResponseWriter, r *http.Request, src *acmeSource) {
	req, e := s.readJWSFlex(w, r, src.slug)
	if e != nil {
		fail(w, e)
		return
	}
	if src.proxy {
		writeACMEError(w, http.StatusBadRequest, "malformed", "revocation via the public ACME proxy endpoint is not supported; revoke the certificate via the Admin UI")
		return
	}

	var body struct {
		Certificate string `json:"certificate"`
		Reason      *int   `json:"reason"`
	}
	if err := json.Unmarshal(req.payload, &body); err != nil || strings.TrimSpace(body.Certificate) == "" {
		writeACMEError(w, http.StatusBadRequest, "malformed", "certificate field is required")
		return
	}
	certDER, err := base64.RawURLEncoding.DecodeString(body.Certificate)
	if err != nil {
		writeACMEError(w, http.StatusBadRequest, "malformed", "invalid base64url certificate")
		return
	}
	parsedCert, err := x509.ParseCertificate(certDER)
	if err != nil || parsedCert.SerialNumber == nil {
		writeACMEError(w, http.StatusBadRequest, "malformed", "invalid X.509 DER certificate")
		return
	}
	reason := 0
	if body.Reason != nil {
		reason = *body.Reason
	}
	if !((reason >= 0 && reason <= 6) || reason == 9 || reason == 10) {
		writeACMEError(w, http.StatusBadRequest, "badRevocationReason", fmt.Sprintf("unsupported RFC 5280 revocation reason %d", reason))
		return
	}

	if req.acc != nil {
		pol, pe := s.policy(req.acc, src, r)
		if pe != nil {
			fail(w, pe)
			return
		}
		names := append([]string(nil), parsedCert.DNSNames...)
		if len(names) == 0 && strings.TrimSpace(parsedCert.Subject.CommonName) != "" {
			names = append(names, parsedCert.Subject.CommonName)
		}
		if len(names) == 0 {
			writeACMEError(w, http.StatusForbidden, "unauthorized", "account policy cannot verify authorization for a certificate without DNS names")
			return
		}
		for _, n := range names {
			if !MatchesDomainPolicy(n, pol.domains) {
				writeACMEError(w, http.StatusForbidden, "unauthorized", fmt.Sprintf("account policy does not cover domain %q", n))
				return
			}
		}
	} else {
		eq, ok := req.key.(interface{ Equal(crypto.PublicKey) bool })
		if !ok || !eq.Equal(parsedCert.PublicKey) {
			writeACMEError(w, http.StatusForbidden, "unauthorized", "JWK public key does not match the certificate public key")
			return
		}
	}

	serialHex := strings.ToUpper(hex.EncodeToString(parsedCert.SerialNumber.Bytes()))
	rec, err := s.repo.FindCertBySerial(src.id, serialHex)
	if err != nil {
		writeACMEError(w, http.StatusNotFound, "malformed", "certificate not found for this issuing sub-CA")
		return
	}
	storedCert, err := pki.ParseCertPEM(rec.CertPEM)
	if err != nil || !bytes.Equal(storedCert.Raw, parsedCert.Raw) {
		writeACMEError(w, http.StatusNotFound, "malformed", "certificate mismatch for serial number")
		return
	}
	if rec.Status == "revoked" {
		writeACMEError(w, http.StatusBadRequest, "alreadyRevoked", "certificate has already been revoked")
		return
	}

	if _, err := s.pki.RevokeCertificate(store.AccessScope{IsSuperAdmin: true, Actor: "internal-acme"}, rec.ID, reason); err != nil {
		writeACMEError(w, http.StatusInternalServerError, "serverInternal", err.Error())
		return
	}

	s.mu.Lock()
	onRevoke := s.onRevokeFn
	s.mu.Unlock()
	if onRevoke != nil {
		onRevoke(r.Context(), src.id)
	}
	mode := "jwk"
	if req.acc != nil {
		mode = "kid"
	}
	s.audit.Record(src.tenantID, "acme-client", r.RemoteAddr, "acme.cert_revoked", "certificate", rec.ID, map[string]any{
		"serial": serialHex,
		"reason": reason,
		"mode":   mode,
	})
	w.WriteHeader(http.StatusOK)
}

// handleKeyChange implements RFC 8555 §7.3.5 account key rollover.
func (s *Server) handleKeyChange(w http.ResponseWriter, r *http.Request, src *acmeSource) {
	req, e := s.readJWS(w, r, src.slug, false)
	if e != nil {
		fail(w, e)
		return
	}
	if _, pe := s.policy(req.acc, src, r); pe != nil {
		fail(w, pe)
		return
	}
	inner, ie := s.verifyInnerJWS(req.payload, req.url, r)
	if ie != nil {
		fail(w, ie)
		return
	}
	var body struct {
		Account string          `json:"account"`
		OldKey  json.RawMessage `json:"oldKey"`
	}
	if err := json.Unmarshal(inner.payload, &body); err != nil || strings.TrimSpace(body.Account) == "" || len(body.OldKey) == 0 {
		writeACMEError(w, http.StatusBadRequest, "malformed", "keyChange payload requires account and oldKey")
		return
	}

	expectedAcct := canonicalHTTPURL(s.base(src.slug) + "/acct/" + req.acc.ID)
	gotAcct := canonicalHTTPURL(body.Account)
	acctMatch := gotAcct == expectedAcct
	if !acctMatch && r.Host != "" {
		acctMatch = gotAcct == canonicalHTTPURL("https://"+r.Host+"/acme/"+strings.TrimPrefix(src.slug, "public:")+"/acct/"+req.acc.ID)
		if strings.HasPrefix(src.slug, "public:") {
			acctMatch = gotAcct == canonicalHTTPURL("https://"+r.Host+"/acme/public/"+strings.TrimPrefix(src.slug, "public:")+"/acct/"+req.acc.ID)
		}
	}
	if !acctMatch {
		writeACMEError(w, http.StatusUnauthorized, "unauthorized", "inner keyChange account URL does not match outer kid")
		return
	}

	_, oldThumb, err := parseJWK(body.OldKey)
	if err != nil || oldThumb != req.thumbprint {
		writeACMEError(w, http.StatusUnauthorized, "unauthorized", "inner keyChange oldKey does not match current account key")
		return
	}
	if inner.thumbprint == req.thumbprint {
		writeACMEError(w, http.StatusBadRequest, "badPublicKey", "new account key must differ from the current key")
		return
	}

	if existing, ok := s.repo.FindACMEServerAccountByKey(src.slug, inner.thumbprint); ok && existing.ID != req.acc.ID {
		w.Header().Set("Location", s.base(src.slug)+"/acct/"+existing.ID)
		writeACMEError(w, http.StatusConflict, "malformed", "target key is already associated with another ACME account")
		return
	}

	stored, err := s.repo.FindACMEServerAccount(req.acc.ID)
	if err != nil {
		writeACMEError(w, http.StatusInternalServerError, "serverInternal", "account record missing")
		return
	}
	stored.JWK = inner.jwkRaw
	stored.PreviousThumbprints = append(stored.PreviousThumbprints, oldThumb) // dns-persist-01 records may name an earlier key
	stored.Thumbprint = inner.thumbprint
	super := store.AccessScope{IsSuperAdmin: true, Actor: "internal-acme"}
	if err := s.repo.SaveACMEServerAccount(super, stored); err != nil {
		writeACMEError(w, http.StatusInternalServerError, "serverInternal", "account key update failed")
		return
	}
	if req.acc.EABKID != "" {
		if tok, tErr := s.repo.FindEABByKID(req.acc.EABKID); tErr == nil && tok.BoundAccountThumbprint == oldThumb {
			tok.BoundAccountThumbprint = inner.thumbprint
			_ = s.repo.SaveEABToken(super, tok)
		}
	}

	s.mu.Lock()
	req.acc.Key = inner.key
	req.acc.Thumbprint = inner.thumbprint
	s.mu.Unlock()

	s.audit.Record(src.tenantID, "acme-client", r.RemoteAddr, "acme.account_key_changed", "acme_account", req.acc.ID, map[string]any{
		"old_thumbprint": oldThumb,
		"new_thumbprint": inner.thumbprint,
	})
	writeJSON(w, http.StatusOK, s.accountJSON(req.acc))
}

func stripRootCertsFromPEMBundle(pemBundle string) string {
	var out bytes.Buffer
	rest := []byte(pemBundle)
	idx := 0
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		if idx > 0 {
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
				if c.Subject.String() == c.Issuer.String() && c.CheckSignatureFrom(c) == nil {
					continue // omit self-signed root CA from served ACME chain (RFC 8555 §7.4.2)
				}
			}
		}
		idx++
		_ = pem.Encode(&out, blk)
	}
	if out.Len() == 0 {
		return pemBundle
	}
	return out.String()
}

func checkCSRKeyStrength(csr *x509.CertificateRequest) string {
	switch csr.SignatureAlgorithm {
	case x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return "SHA-1 CSR signatures are not accepted"
	}
	switch k := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 || k.N.BitLen() > 8192 || k.E < 3 || k.E%2 == 0 {
			return "RSA CSR key must be 2048..8192 bits with odd exponent >= 3"
		}
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize < 256 {
			return "ECDSA CSR key must be at least 256 bits"
		}
	case ed25519.PublicKey:
		return ""
	default:
		return "unsupported CSR public key algorithm"
	}
	return ""
}

// csrMatchesOrder requires the CSR to contain exactly the names of the order (RFC 8555 §7.4) and nothing else.
func csrMatchesOrder(csr *x509.CertificateRequest, idents []acmeIdentifier) string {
	if len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs) > 0 {
		return "CSR may only contain DNS names"
	}
	want := make([]string, 0, len(idents))
	for _, id := range idents {
		want = append(want, id.Value)
	}
	got := make([]string, 0, len(csr.DNSNames))
	for _, n := range csr.DNSNames {
		got = append(got, strings.ToLower(n))
	}
	if cn := strings.ToLower(csr.Subject.CommonName); cn != "" && !slices.Contains(got, cn) {
		got = append(got, cn)
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(slices.Compact(want), slices.Compact(got)) {
		return "CSR names do not match the order"
	}
	return ""
}

func (s *Server) accountJSON(acc *acmeAccountSession) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	status := "valid"
	if acc.Deactivated {
		status = "deactivated"
	}
	out := map[string]any{
		"status": status,
		"orders": s.base(acc.CASlug) + "/acct/" + acc.ID + "/orders",
	}
	if len(acc.Contact) > 0 {
		out["contact"] = acc.Contact
	}
	return out
}

func (s *Server) orderJSONLocked(o *acmeOrderSession) map[string]any {
	base := s.base(o.CASlug)
	authz := make([]string, 0, len(o.AuthzIDs))
	for _, id := range o.AuthzIDs {
		authz = append(authz, base+"/authz/"+id)
	}
	out := map[string]any{
		"status":         o.Status,
		"expires":        o.Expires.Format(time.RFC3339),
		"identifiers":    o.Identifiers,
		"authorizations": authz,
		"finalize":       base + "/finalize/" + o.ID,
	}
	if o.CertPEM != "" {
		out["certificate"] = base + "/cert/" + o.ID
	}
	return out
}

func (s *Server) authzJSONLocked(a *acmeAuthz) map[string]any {
	ident := a.Identifier
	wildcard := strings.HasPrefix(ident.Value, "*.")
	ident.Value = strings.TrimPrefix(ident.Value, "*.")
	out := map[string]any{
		"status":     a.Status,
		"identifier": ident,
		"expires":    s.orders[a.OrderID].Expires.Format(time.RFC3339),
		"challenges": s.challengesJSONLocked(a),
	}
	// RFC 8555 §7.1.4: wildcard field MUST be present and true for wildcard authorizations, and MUST be absent otherwise.
	if wildcard {
		out["wildcard"] = true
	}
	return out
}

// offers: wildcards only via dns-01 (RFC 8555 §7.1.3; RFC 8737 §3 rules out tls-alpn-01), otherwise all three.
func offers(a *acmeAuthz, challType string) bool {
	return challType == challDNS01 || challType == challPersist || !strings.HasPrefix(a.Identifier.Value, "*.")
}

func (s *Server) challengesJSONLocked(a *acmeAuthz) []map[string]any {
	out := []map[string]any{}
	for _, t := range []string{challHTTP01, challDNS01, challTLSALPN01, challPersist} {
		if offers(a, t) && (t != challPersist || s.persistOffered(s.orders[a.OrderID].CASlug)) {
			out = append(out, s.challengeJSONLocked(a, t))
		}
	}
	return out
}

func (s *Server) challengeJSONLocked(a *acmeAuthz, challType string) map[string]any {
	status, token := a.Status, a.Token
	switch challType {
	case challDNS01:
		token = a.DNSToken
	case challTLSALPN01:
		token = a.ALPNToken
	}
	if a.Tried != "" && a.Tried != challType {
		status = "pending" // the other type was validated
	}
	out := map[string]any{
		"type":   challType,
		"status": status,
		"url":    s.base(s.orders[a.OrderID].CASlug) + "/chall/" + a.ID + "." + challType,
		"token":  token,
	}
	if challType == challPersist { // draft-ietf-acme-dns-persist-03 §3.1: no token, the issuer names instead
		delete(out, "token")
		out["issuerDomainNames"] = []string{s.persistIssuer()}
	}
	if status == "valid" && !a.ValidatedAt.IsZero() {
		out["validated"] = a.ValidatedAt.UTC().Format(time.RFC3339)
	}
	if a.Error != "" && a.Tried == challType {
		out["error"] = map[string]any{"type": "urn:ietf:params:acme:error:incorrectResponse", "detail": a.Error, "status": http.StatusForbidden}
	}
	return out
}

// pruneLocked removes expired orders including their authz so the maps do not grow without limit.
func (s *Server) pruneLocked(now time.Time) {
	for id, o := range s.orders {
		if now.After(o.Expires) {
			for _, a := range o.AuthzIDs {
				delete(s.authzs, a)
			}
			delete(s.orders, id)
		}
	}
}

// MatchesDomainPolicy checks a name against the domain patterns of an EAB token or of access without EAB:
//   - exact: www.example.com
//   - *.example.com: all subdomains of any depth, not example.com itself
//   - nas*.example.com: wildcard only in the first label, the rest must match exactly
//   - *: everything
//
// "nas*" used to be a plain prefix comparison and also matched nas.evil.com.
func MatchesDomainPolicy(fqdn string, patterns []string) bool {
	fqdn = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	for _, p := range patterns {
		p = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(p)), ".")
		switch {
		case p == "*" || p == fqdn:
			return true
		case strings.HasPrefix(p, "*."):
			if suffix := p[1:]; strings.HasSuffix(fqdn, suffix) && len(fqdn) > len(suffix) {
				return true
			}
		case strings.Contains(p, "*"):
			pLabel, pRest, _ := strings.Cut(p, ".")
			fLabel, fRest, _ := strings.Cut(fqdn, ".")
			if ok, _ := path.Match(pLabel, fLabel); ok && pRest == fRest && !strings.Contains(fLabel, "*") {
				return true
			}
		}
	}
	return false
}

// ValidDomainPattern only allows the patterns of MatchesDomainPolicy: host name characters, "*" only in the first label.
func ValidDomainPattern(p string) bool {
	p = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(p)), ".")
	if p == "*" {
		return true
	}
	if p == "" || len(p) > 253 {
		return false
	}
	labels := strings.Split(p, ".")
	for i, l := range labels {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return false
		}
		for _, c := range l {
			ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '*' && i == 0
			if !ok {
				return false
			}
		}
	}
	return true
}

func (s *Server) issueNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	n := base64.RawURLEncoding.EncodeToString(b)
	now := s.now()
	s.mu.Lock()
	if len(s.nonces) >= 10000 && now.Sub(s.nonceLastSweep) >= 10*time.Second {
		s.nonceLastSweep = now
		for k, exp := range s.nonces {
			if now.After(exp) {
				delete(s.nonces, k)
			}
		}
	}
	if len(s.nonces) >= maxACMENonces {
		evicted := 0
		for k := range s.nonces {
			delete(s.nonces, k)
			evicted++
			if evicted >= 1024 {
				break
			}
		}
	}
	s.nonces[n] = now.Add(15 * time.Minute)
	s.mu.Unlock()
	return n
}

func matchCIDRStrings(ip net.IP, cidrs []string) bool {
	if ip == nil {
		return false
	}
	for _, raw := range cidrs {
		_, netw, err := net.ParseCIDR(strings.TrimSpace(raw))
		if err == nil && netw.Contains(ip) {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, e *acmeErr) { writeACMEError(w, e.code, e.typ, e.detail) }

func writeACMEError(w http.ResponseWriter, code int, errType, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":   "urn:ietf:params:acme:error:" + errType,
		"detail": detail,
		"status": code,
	})
}

// loadAccount returns an account from the cache or from the repository (after a restart); nil if unknown.
func (s *Server) loadAccount(id string) *acmeAccountSession {
	s.mu.Lock()
	acc, ok := s.accounts[id]
	s.mu.Unlock()
	if ok {
		return acc
	}
	stored, err := s.repo.FindACMEServerAccount(id)
	if err != nil {
		return nil
	}
	key, thumb, err := parseJWK(stored.JWK)
	if err != nil || thumb != stored.Thumbprint {
		return nil
	}
	acc = &acmeAccountSession{
		ID:          stored.ID,
		TenantID:    stored.TenantID,
		CASlug:      stored.CASlug,
		EABKID:      stored.EABKID,
		Key:         key,
		Thumbprint:  thumb,
		Contact:     stored.Contact,
		Deactivated: stored.Deactivated,
	}
	s.mu.Lock()
	s.accounts[id] = acc
	s.mu.Unlock()
	return acc
}

func newToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// lookupTXTVia queries TXT records via the DNS server chosen in the system settings (per zone or global)
// (empty = system resolver) so dns-01 also sees internal zones.
func lookupTXTVia(repo *store.Repository) func(ctx context.Context, name string) ([]string, error) {
	return func(ctx context.Context, name string) ([]string, error) {
		res := net.DefaultResolver
		if addr := strings.TrimSpace(repo.GetSystemSettings(store.SystemRuntimeSettings{}).DNSServerFor(name)); addr != "" {
			if _, _, err := net.SplitHostPort(addr); err != nil {
				addr = net.JoinHostPort(addr, "53")
			}
			res = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			}}
		}
		return res.LookupTXT(ctx, name)
	}
}
