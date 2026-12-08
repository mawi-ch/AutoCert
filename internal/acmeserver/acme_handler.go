package acmeserver

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// Server implementiert einen RFC-8555-konformen internen ACME-Server (certbot, lego, acme.sh, win-acme, Synology)
// und den Public-ACME-Proxy. Konten sind per JWS an ihren Schlüssel gebunden. Zugang entweder per EAB-Token
// oder – falls die Quelle es erlaubt – ohne EAB über eine Richtlinie aus Domains und Quell-Netzen.
type Server struct {
	baseURL       string
	repo          *store.Repository
	vault         *acrypto.EnvelopeVault
	pki           *pki.Engine
	audit         *audit.Logger
	publicProxyFn func(ctx context.Context, tenantID, dnsProviderID string, csr *x509.CertificateRequest) (string, error)
	// fetchHTTP01 liefert den Inhalt von http://<domain>/.well-known/acme-challenge/<token>; in Tests ersetzbar.
	fetchHTTP01 func(ctx context.Context, domain, token string) (string, error)
	// lookupTXT liefert die TXT-Einträge eines Namens für dns-01; in Tests ersetzbar.
	lookupTXT func(ctx context.Context, name string) ([]string, error)
	now       func() time.Time

	mu       sync.Mutex
	nonces   map[string]time.Time
	accounts map[string]*acmeAccountSession
	orders   map[string]*acmeOrderSession
	authzs   map[string]*acmeAuthz
}

// acmeAccountSession ist ein Konto mit geparstem Schlüssel; dauerhaft gespeichert als store.ACMEServerAccount,
// s.accounts ist nur der Cache.
type acmeAccountSession struct {
	ID         string
	TenantID   string
	CASlug     string
	EABKID     string // leer = Konto ohne EAB (Richtlinie der Quelle)
	Key        crypto.PublicKey
	Thumbprint string
}

type acmeOrderSession struct {
	ID          string
	AccountID   string
	CASlug      string
	Status      string // pending, ready, valid
	Identifiers []acmeIdentifier
	AuthzIDs    []string
	CertPEM     string
	Expires     time.Time
}

type acmeAuthz struct {
	ID         string
	OrderID    string
	Identifier acmeIdentifier
	Token      string // http-01
	DNSToken   string // dns-01 (eigenes Token je Challenge, RFC 8555 §8)
	Status     string // pending, valid, invalid
	Tried      string // Challenge-Typ, der geprüft wurde
	Error      string // Grund bei invalid (RFC 8555 §8: error im Challenge-Objekt)
}

const (
	challHTTP01 = "http-01"
	challDNS01  = "dns-01"
)

type acmeIdentifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// acmeSource ist das Ziel einer ACME-URL: eine aktive Sub-CA oder ein DNS-Provider des Public-Proxys.
type acmeSource struct {
	slug     string
	tenantID string
	id       string // Sub-CA- bzw. DNS-Provider-ID
	proxy    bool
	open     *store.ACMEOpenAccess
}

// accountPolicy ist, was ein Konto gerade darf – immer frisch aus Token bzw. Quelle, damit Widerruf sofort greift.
type accountPolicy struct {
	domains []string
	cidrs   []string
	preauth bool
}

func NewServer(baseURL string, repo *store.Repository, vault *acrypto.EnvelopeVault, pkiEngine *pki.Engine, auditLog *audit.Logger) *Server {
	return &Server{
		baseURL:     strings.TrimRight(baseURL, "/"),
		repo:        repo,
		vault:       vault,
		pki:         pkiEngine,
		audit:       auditLog,
		fetchHTTP01: fetchHTTP01,
		lookupTXT:   lookupTXTVia(repo),
		now:         time.Now,
		nonces:      make(map[string]time.Time),
		accounts:    make(map[string]*acmeAccountSession),
		orders:      make(map[string]*acmeOrderSession),
		authzs:      make(map[string]*acmeAuthz),
	}
}

// SetPublicProxyFunc registriert den DNS-01 Callback für /acme/public/{dnsProviderID}/directory.
func (s *Server) SetPublicProxyFunc(fn func(ctx context.Context, tenantID, dnsProviderID string, csr *x509.CertificateRequest) (string, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.publicProxyFn = fn
}

// CreateEABProvisionerToken erzeugt ein EAB-Token (KID + Base64URL-HMAC) für genau eine Quelle: eine Sub-CA
// (subCAID) oder den Public-Proxy eines DNS-Providers (dnsProviderID), gebunden an Domains und Quell-Netze.
func (s *Server) CreateEABProvisionerToken(scope store.AccessScope, tenantID, subCAID, dnsProviderID, description string, allowedDomains, allowedCIDRs []string, allowPreauth bool) (*store.EABToken, string, error) {
	tenant, err := s.repo.GetTenant(scope, tenantID)
	if err != nil {
		return nil, "", err
	}
	if len(allowedDomains) == 0 {
		return nil, "", errors.New("EAB-Policy erfordert mindestens eine erlaubte Domain oder Wildcard")
	}
	if (subCAID == "") == (dnsProviderID == "") {
		return nil, "", errors.New("EAB-Token braucht genau ein Ziel: Sub-CA oder DNS-Provider")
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
		Description:        description,
		KID:                kid,
		HMACSecretSealed:   sealedHMAC,
		AllowedDomains:     allowedDomains,
		AllowedSourceCIDRs: allowedCIDRs,
		AllowPreauthorized: allowPreauth,
	}
	if err := s.repo.SaveEABToken(scope, tok); err != nil {
		return nil, "", err
	}
	return tok, hmacB64, nil
}

// ServeHTTP bedient alle RFC-8555 ACME-Routen unter /acme/{caSlug}/... und /acme/public/{dnsProviderID}/...
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", s.issueNonce())
	w.Header().Set("Cache-Control", "no-store")

	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/acme/"), "/"), "/")
	if len(parts) < 2 {
		writeACMEError(w, http.StatusNotFound, "malformed", "ungültiger ACME-Endpunktpfad")
		return
	}
	caSlug := parts[0]
	if caSlug == "public" {
		if len(parts) < 3 {
			writeACMEError(w, http.StatusNotFound, "malformed", "ungültiger Public-ACME-Proxy-Pfad (/acme/public/{dnsProviderID}/...)")
			return
		}
		caSlug = "public:" + parts[1]
		parts = parts[1:]
	}
	action, id := parts[1], ""
	if len(parts) >= 3 {
		id = parts[2]
	}

	src, e := s.source(caSlug)
	if e != nil {
		fail(w, e)
		return
	}
	switch action {
	case "directory":
		s.handleDirectory(w, src)
	case "new-nonce":
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusNoContent)
		}
	case "new-account":
		s.handleNewAccount(w, r, src)
	case "new-order":
		s.handleNewOrder(w, r, src)
	case "acct", "order", "authz", "chall", "finalize", "cert":
		if id == "" {
			writeACMEError(w, http.StatusNotFound, "malformed", "Ressourcen-ID fehlt")
			return
		}
		s.handleResource(w, r, src, action, id)
	default:
		writeACMEError(w, http.StatusNotFound, "malformed", "unbekannte ACME-Ressource")
	}
}

// source löst eine ACME-URL in ihre Quelle auf; nur aktive Sub-CAs bzw. existierende DNS-Provider bei aktivem Modul.
func (s *Server) source(caSlug string) (*acmeSource, *acmeErr) {
	if dpID, ok := strings.CutPrefix(caSlug, "public:"); ok {
		if !s.repo.IsPublicACMEEnabled() {
			return nil, newErr(http.StatusServiceUnavailable, "serverInternal", "Public ACME Modul ist deaktiviert")
		}
		dp, err := s.repo.GetDNSProvider(store.AccessScope{IsSuperAdmin: true}, dpID)
		if err != nil {
			return nil, newErr(http.StatusNotFound, "malformed", "DNS-Provider nicht gefunden")
		}
		return &acmeSource{slug: caSlug, tenantID: dp.TenantID, id: dp.ID, proxy: true, open: dp.ACMEOpenAccess}, nil
	}
	if !s.repo.IsInternalPKIEnabled() {
		return nil, newErr(http.StatusServiceUnavailable, "serverInternal", "Modul Interne PKI ist deaktiviert")
	}
	ca, err := s.repo.GetCABySlugUnauthenticated(caSlug)
	if err != nil || ca.Status != "active" {
		return nil, newErr(http.StatusNotFound, "malformed", "Sub-CA nicht gefunden oder nicht aktiv")
	}
	return &acmeSource{slug: caSlug, tenantID: ca.TenantID, id: ca.ID, open: ca.ACMEOpenAccess}, nil
}

func (s *Server) handleDirectory(w http.ResponseWriter, src *acmeSource) {
	prefix := s.base(src.slug)
	writeJSON(w, http.StatusOK, map[string]any{
		"newNonce":   prefix + "/new-nonce",
		"newAccount": prefix + "/new-account",
		"newOrder":   prefix + "/new-order",
		"meta": map[string]any{
			"externalAccountRequired": src.open == nil,
			"website":                 s.baseURL,
		},
	})
}

type eabJWS struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

func (s *Server) handleNewAccount(w http.ResponseWriter, r *http.Request, src *acmeSource) {
	req, e := s.readJWS(r, src.slug, true)
	if e != nil {
		fail(w, e)
		return
	}
	var body struct {
		OnlyReturnExisting     bool    `json:"onlyReturnExisting"`
		ExternalAccountBinding *eabJWS `json:"externalAccountBinding"`
	}
	if err := json.Unmarshal(req.payload, &body); err != nil {
		writeACMEError(w, http.StatusBadRequest, "malformed", "ungültiges Account-JSON")
		return
	}

	// RFC 8555 §7.3.1: gleicher Schlüssel unter gleicher Quelle → bestehendes Konto.
	var existing *acmeAccountSession
	if stored, ok := s.repo.FindACMEServerAccountByKey(src.slug, req.thumbprint); ok {
		existing = s.loadAccount(stored.ID)
	}
	if existing != nil {
		w.Header().Set("Location", s.base(src.slug)+"/acct/"+existing.ID)
		writeJSON(w, http.StatusOK, s.accountJSON(existing))
		return
	}
	if body.OnlyReturnExisting {
		writeACMEError(w, http.StatusBadRequest, "accountDoesNotExist", "kein Konto für diesen Schlüssel")
		return
	}

	acc := &acmeAccountSession{ID: store.NewUUID(), TenantID: src.tenantID, CASlug: src.slug, Key: req.key, Thumbprint: req.thumbprint}
	if body.ExternalAccountBinding != nil {
		tok, e := s.verifyEAB(r, src, req, body.ExternalAccountBinding)
		if e != nil {
			fail(w, e)
			return
		}
		acc.EABKID = tok.KID
	} else if src.open == nil {
		writeACMEError(w, http.StatusUnauthorized, "externalAccountRequired", "diese Quelle erfordert ein EAB-Token")
		return
	}
	if _, e := s.policy(acc, src, r); e != nil {
		fail(w, e)
		return
	}

	if err := s.repo.SaveACMEServerAccount(store.AccessScope{IsSuperAdmin: true, Actor: "internal-acme"}, &store.ACMEServerAccount{
		ID: acc.ID, TenantID: acc.TenantID, CASlug: acc.CASlug, EABKID: acc.EABKID, JWK: req.jwkRaw, Thumbprint: acc.Thumbprint,
	}); err != nil {
		writeACMEError(w, http.StatusInternalServerError, "serverInternal", "Konto konnte nicht gespeichert werden")
		return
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

// verifyEAB prüft das EAB nach RFC 8555 §7.3.4: Token gehört zur Quelle, ist gültig, HMAC stimmt
// und der eingebettete Schlüssel ist der Kontoschlüssel.
func (s *Server) verifyEAB(r *http.Request, src *acmeSource, req *jwsRequest, eab *eabJWS) (*store.EABToken, *acmeErr) {
	unauth := func(msg string) *acmeErr { return newErr(http.StatusUnauthorized, "unauthorized", msg) }
	protRaw, err := base64.RawURLEncoding.DecodeString(eab.Protected)
	if err != nil {
		return nil, unauth("ungültiger EAB-Header")
	}
	var h struct{ Alg, KID, URL string }
	if json.Unmarshal(protRaw, &h) != nil || h.Alg != "HS256" || h.URL != s.baseURL+r.URL.Path {
		return nil, unauth("EAB-Header unvollständig (alg HS256, kid, url)")
	}
	tok, err := s.repo.FindEABByKID(h.KID)
	if err != nil || tok.TenantID != src.tenantID || !tokenTargets(tok, src) {
		return nil, newErr(http.StatusUnauthorized, "unauthorized", "EAB-Token unbekannt oder für eine andere Quelle ausgestellt")
	}
	if tok.ExpiresAt != nil && s.now().After(*tok.ExpiresAt) {
		return nil, unauth("EAB-Token ist abgelaufen")
	}
	payload, err := base64.RawURLEncoding.DecodeString(eab.Payload)
	if err != nil {
		return nil, unauth("ungültiger EAB-Payload")
	}
	if _, thumb, err := parseJWK(payload); err != nil || thumb != req.thumbprint {
		return nil, unauth("EAB bindet einen anderen Schlüssel als das Konto")
	}
	tenant, err := s.repo.GetTenant(store.AccessScope{IsSuperAdmin: true}, tok.TenantID)
	if err != nil {
		return nil, newErr(http.StatusInternalServerError, "serverInternal", "Mandantenkontext fehlerhaft")
	}
	rawHMAC, err := s.vault.OpenTenantSecret(tok.TenantID, tenant.WrappedDEK, "acme_eab", tok.ID, tok.HMACSecretSealed)
	if err != nil {
		return nil, newErr(http.StatusInternalServerError, "serverInternal", "EAB-Schlüsselprüfung fehlgeschlagen")
	}
	mac := hmac.New(sha256.New, rawHMAC)
	mac.Write([]byte(eab.Protected + "." + eab.Payload))
	acrypto.ZeroBytes(rawHMAC)
	gotSig, sigErr := base64.RawURLEncoding.DecodeString(eab.Signature)
	if sigErr != nil || !hmac.Equal(mac.Sum(nil), gotSig) {
		return nil, unauth("ungültige EAB-HMAC-Signatur")
	}
	return tok, nil
}

func tokenTargets(tok *store.EABToken, src *acmeSource) bool {
	if src.proxy {
		return tok.DNSProviderID == src.id
	}
	return tok.DNSProviderID == "" && tok.IssuingCAID == src.id
}

// policy liefert die aktuellen Rechte eines Kontos und prüft die Quell-IP der Anfrage.
func (s *Server) policy(acc *acmeAccountSession, src *acmeSource, r *http.Request) (*accountPolicy, *acmeErr) {
	var p accountPolicy
	if acc.EABKID != "" {
		tok, err := s.repo.FindEABByKID(acc.EABKID)
		if err != nil || (tok.ExpiresAt != nil && s.now().After(*tok.ExpiresAt)) {
			return nil, newErr(http.StatusUnauthorized, "unauthorized", "EAB-Token des Kontos wurde widerrufen oder ist abgelaufen")
		}
		p = accountPolicy{domains: tok.AllowedDomains, cidrs: tok.AllowedSourceCIDRs, preauth: tok.AllowPreauthorized}
	} else {
		if src.open == nil {
			return nil, newErr(http.StatusUnauthorized, "externalAccountRequired", "Zugang ohne EAB ist für diese Quelle deaktiviert")
		}
		p = accountPolicy{domains: src.open.AllowedDomains, cidrs: src.open.AllowedCIDRs}
	}
	// Beim Proxy validiert die öffentliche CA per DNS-01 – intern gibt es keine Vorab-Freigabe ohne EAB-Erlaubnis.
	p.preauth = p.preauth || src.proxy
	if len(p.domains) == 0 {
		return nil, newErr(http.StatusForbidden, "unauthorized", "keine erlaubten Domains konfiguriert")
	}
	if len(p.cidrs) > 0 && !matchCIDRStrings(auth.ExtractRemoteIP(r), p.cidrs) {
		return nil, newErr(http.StatusForbidden, "unauthorized", "Quell-IP ist für dieses Konto nicht freigeschaltet")
	}
	return &p, nil
}

func (s *Server) handleNewOrder(w http.ResponseWriter, r *http.Request, src *acmeSource) {
	req, e := s.readJWS(r, src.slug, false)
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
	}
	if err := json.Unmarshal(req.payload, &body); err != nil || len(body.Identifiers) == 0 {
		writeACMEError(w, http.StatusBadRequest, "malformed", "keine Identifiers in Order angegeben")
		return
	}
	for i, ident := range body.Identifiers {
		fqdn := strings.ToLower(strings.TrimSpace(ident.Value))
		body.Identifiers[i].Value = fqdn
		if ident.Type != "dns" {
			writeACMEError(w, http.StatusBadRequest, "unsupportedIdentifier", "nur DNS-Identifier werden unterstützt")
			return
		}
		if !MatchesDomainPolicy(fqdn, pol.domains) {
			writeACMEError(w, http.StatusForbidden, "rejectedIdentifier", fmt.Sprintf("Domain %q ist durch die Richtlinie nicht freigegeben", fqdn))
			return
		}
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
	authzStatus := "pending"
	if pol.preauth {
		authzStatus, order.Status = "valid", "ready"
	}
	s.mu.Lock()
	s.pruneLocked(now)
	for _, ident := range body.Identifiers {
		a := &acmeAuthz{ID: store.NewUUID(), OrderID: order.ID, Identifier: ident, Token: newToken(), DNSToken: newToken(), Status: authzStatus}
		s.authzs[a.ID] = a
		order.AuthzIDs = append(order.AuthzIDs, a.ID)
	}
	s.orders[order.ID] = order
	out := s.orderJSONLocked(order)
	s.mu.Unlock()

	w.Header().Set("Location", s.base(src.slug)+"/order/"+order.ID)
	writeJSON(w, http.StatusCreated, out)
}

// handleResource bedient alle POST-as-GET- und Aktions-Ressourcen; jede gehört genau einem Konto.
func (s *Server) handleResource(w http.ResponseWriter, r *http.Request, src *acmeSource, action, id string) {
	req, e := s.readJWS(r, src.slug, false)
	if e != nil {
		fail(w, e)
		return
	}
	notFound := func() { writeACMEError(w, http.StatusNotFound, "malformed", "Ressource existiert nicht") }

	if action == "acct" {
		if id != req.acc.ID {
			writeACMEError(w, http.StatusUnauthorized, "unauthorized", "fremdes Konto")
			return
		}
		writeJSON(w, http.StatusOK, s.accountJSON(req.acc))
		return
	}

	// Challenge-URLs heissen chall/<authz-id>.<typ>; ohne Typ http-01 (ältere URLs).
	challType := challHTTP01
	if action == "chall" {
		if aid, t, ok := strings.Cut(id, "."); ok {
			id, challType = aid, t
		}
		if challType != challHTTP01 && challType != challDNS01 {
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
		out := s.orderJSONLocked(order)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, out)
	case "authz":
		s.mu.Lock()
		out := s.authzJSONLocked(az)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, out)
	case "chall":
		if !offers(az, challType) {
			writeACMEError(w, http.StatusBadRequest, "malformed", "Challenge-Typ für diese Authz nicht angeboten")
			return
		}
		s.validateChallenge(r.Context(), req, order, az, challType)
		s.mu.Lock()
		out := s.challengeJSONLocked(az, challType)
		s.mu.Unlock()
		w.Header().Set("Link", fmt.Sprintf("<%s/authz/%s>;rel=\"up\"", s.base(src.slug), az.ID))
		writeJSON(w, http.StatusOK, out)
	case "finalize":
		s.handleFinalize(w, r, src, req, order)
	case "cert":
		s.mu.Lock()
		pem := order.CertPEM
		s.mu.Unlock()
		if pem == "" {
			notFound()
			return
		}
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(pem))
	}
}

// validateChallenge prüft http-01 (RFC 8555 §8.3) bzw. dns-01 (§8.4) synchron; der Client fragt danach die Authz ab.
func (s *Server) validateChallenge(ctx context.Context, req *jwsRequest, order *acmeOrderSession, az *acmeAuthz, challType string) {
	s.mu.Lock()
	pending := az.Status == "pending"
	s.mu.Unlock()
	if !pending {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	status, reason := "valid", ""
	if challType == challDNS01 {
		sum := sha256.Sum256([]byte(az.DNSToken + "." + req.thumbprint))
		want := base64.RawURLEncoding.EncodeToString(sum[:])
		name := "_acme-challenge." + strings.TrimPrefix(az.Identifier.Value, "*.")
		txts, err := s.lookupTXT(ctx, name)
		switch {
		case err != nil:
			status, reason = "invalid", "dns-01: "+name+" nicht auflösbar: "+err.Error()
		case !slices.Contains(txts, want):
			status, reason = "invalid", "dns-01: kein passender TXT-Eintrag unter "+name
		}
	} else {
		got, err := s.fetchHTTP01(ctx, az.Identifier.Value, az.Token)
		if err != nil {
			status, reason = "invalid", "http-01 nicht erreichbar: "+err.Error()
		} else if strings.TrimSpace(got) != az.Token+"."+req.thumbprint {
			status, reason = "invalid", "http-01 Key-Authorization stimmt nicht"
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	az.Status, az.Error, az.Tried = status, reason, challType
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

// http01Client folgt Weiterleitungen nur auf http/https an Port 80/443, höchstens 10 (RFC 8555 §8.3).
var http01Client = &http.Client{
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("zu viele Weiterleitungen")
		}
		port := req.URL.Port()
		if (req.URL.Scheme != "http" && req.URL.Scheme != "https") || (port != "" && port != "80" && port != "443") {
			return fmt.Errorf("Weiterleitung auf %s nicht erlaubt (nur http/https an Port 80/443)", req.URL.Redacted())
		}
		return nil
	},
}

func fetchHTTP01(ctx context.Context, domain, token string) (string, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+domain+"/.well-known/acme-challenge/"+token, nil)
	if err != nil {
		return "", err
	}
	resp, err := http01Client.Do(r)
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
	if _, e := s.policy(req.acc, src, r); e != nil {
		fail(w, e)
		return
	}
	s.mu.Lock()
	status := order.Status
	s.mu.Unlock()
	if status != "ready" {
		writeACMEError(w, http.StatusForbidden, "orderNotReady", "Order ist nicht bereit (Status "+status+")")
		return
	}
	var body struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(req.payload, &body); err != nil || body.CSR == "" {
		writeACMEError(w, http.StatusBadRequest, "badCSR", "CSR fehlt")
		return
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(body.CSR)
	if err != nil {
		writeACMEError(w, http.StatusBadRequest, "badCSR", "ungültiges Base64URL-CSR")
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
	if msg := csrMatchesOrder(csr, order.Identifiers); msg != "" {
		writeACMEError(w, http.StatusForbidden, "badCSR", msg)
		return
	}

	var chain, auditEntityID, auditCN, auditSerial string
	if src.proxy {
		s.mu.Lock()
		proxyFn := s.publicProxyFn
		s.mu.Unlock()
		if proxyFn == nil {
			writeACMEError(w, http.StatusServiceUnavailable, "serverInternal", "Public-ACME-Proxy Handler nicht konfiguriert")
			return
		}
		c, pErr := proxyFn(r.Context(), req.acc.TenantID, src.id, csr)
		if pErr != nil {
			writeACMEError(w, http.StatusBadGateway, "serverInternal", pErr.Error())
			return
		}
		chain, auditEntityID, auditCN, auditSerial = c, order.ID, csr.Subject.CommonName, "public-acme"
	} else {
		issued, err := s.pki.SignACMECSR(req.acc.TenantID, src.id, csr, 90)
		if err != nil {
			writeACMEError(w, http.StatusInternalServerError, "serverInternal", err.Error())
			return
		}
		chain, auditEntityID, auditCN, auditSerial = issued.CertPEM+issued.ChainPEM, issued.ID, issued.CommonName, issued.SerialNumber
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

// csrMatchesOrder verlangt, dass das CSR genau die Namen der Order enthält (RFC 8555 §7.4) und sonst nichts.
func csrMatchesOrder(csr *x509.CertificateRequest, idents []acmeIdentifier) string {
	if len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs) > 0 {
		return "CSR darf nur DNS-Namen enthalten"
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
		return "CSR-Namen stimmen nicht mit der Order überein"
	}
	return ""
}

func (s *Server) accountJSON(acc *acmeAccountSession) map[string]any {
	return map[string]any{"status": "valid", "orders": s.base(acc.CASlug) + "/acct/" + acc.ID + "/orders"}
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
	return map[string]any{
		"status":     a.Status,
		"identifier": ident,
		"wildcard":   wildcard,
		"expires":    s.orders[a.OrderID].Expires.Format(time.RFC3339),
		"challenges": s.challengesJSONLocked(a),
	}
}

// offers: Wildcards nur per dns-01 (RFC 8555 §7.1.3), sonst http-01 und dns-01.
func offers(a *acmeAuthz, challType string) bool {
	return challType == challDNS01 || !strings.HasPrefix(a.Identifier.Value, "*.")
}

func (s *Server) challengesJSONLocked(a *acmeAuthz) []map[string]any {
	out := []map[string]any{}
	for _, t := range []string{challHTTP01, challDNS01} {
		if offers(a, t) {
			out = append(out, s.challengeJSONLocked(a, t))
		}
	}
	return out
}

func (s *Server) challengeJSONLocked(a *acmeAuthz, challType string) map[string]any {
	status, token := a.Status, a.Token
	if challType == challDNS01 {
		token = a.DNSToken
	}
	if a.Tried != "" && a.Tried != challType {
		status = "pending" // der andere Typ wurde geprüft
	}
	out := map[string]any{
		"type":   challType,
		"status": status,
		"url":    s.base(s.orders[a.OrderID].CASlug) + "/chall/" + a.ID + "." + challType,
		"token":  token,
	}
	if a.Error != "" && a.Tried == challType {
		out["error"] = map[string]any{"type": "urn:ietf:params:acme:error:incorrectResponse", "detail": a.Error, "status": http.StatusForbidden}
	}
	return out
}

// pruneLocked entfernt abgelaufene Orders samt Authz, damit die Maps nicht unbegrenzt wachsen.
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

// MatchesDomainPolicy prüft einen Namen gegen die Domain-Muster eines EAB-Tokens bzw. Zugangs ohne EAB:
//   - exakt: www.example.com
//   - *.example.com: alle Subdomains beliebiger Tiefe, nicht example.com selbst
//   - nas*.example.com: Platzhalter nur im ersten Label, der Rest muss exakt passen
//   - *: alles
//
// Früher war "nas*" ein reiner Präfixvergleich und passte auch auf nas.evil.com.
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

// ValidDomainPattern lässt nur die Muster von MatchesDomainPolicy zu: Hostname-Zeichen, "*" nur im ersten Label.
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
	if len(s.nonces) >= 10000 {
		for k, exp := range s.nonces {
			if now.After(exp) {
				delete(s.nonces, k)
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

// loadAccount liefert ein Konto aus dem Cache oder aus dem Repository (nach einem Neustart); nil, wenn unbekannt.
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
	acc = &acmeAccountSession{ID: stored.ID, TenantID: stored.TenantID, CASlug: stored.CASlug, EABKID: stored.EABKID, Key: key, Thumbprint: thumb}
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

// lookupTXTVia fragt TXT-Einträge über den in den Systemeinstellungen gewählten DNS-Server (je Zone oder global) ab
// (leer = System-Resolver), damit dns-01 auch interne Zonen sieht.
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
