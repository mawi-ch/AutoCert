package acmeserver

import (
	"context"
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
	"strings"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// Server implementiert einen RFC-8555-konformen internen ACME-Server für Synology DSM,
// Windows (win-acme), Linux (certbot/lego/acme.sh) inkl. FQDN- und IP-gebundener EAB-Policies.
type Server struct {
	baseURL       string
	repo          *store.Repository
	vault         *acrypto.EnvelopeVault
	pki           *pki.Engine
	audit         *audit.Logger
	deniedDomains []string
	publicProxyFn func(ctx context.Context, tenantID, dnsProviderID string, csr *x509.CertificateRequest) (string, error)

	mu       sync.Mutex
	nonces   map[string]time.Time
	accounts map[string]*acmeAccountSession
	orders   map[string]*acmeOrderSession
}

type acmeAccountSession struct {
	ID                 string
	TenantID           string
	CASlug             string
	EABTokenID         string
	AllowedDomains     []string
	AllowPreauthorized bool
}

type acmeOrderSession struct {
	ID          string
	AccountID   string
	TenantID    string
	SubCAID     string
	CASlug      string
	Status      string // pending, ready, valid, invalid
	Identifiers []acmeIdentifier
	AuthzIDs    []string
	CertPEM     string
	Expires     time.Time
}

type acmeIdentifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

func NewServer(baseURL string, repo *store.Repository, vault *acrypto.EnvelopeVault, pkiEngine *pki.Engine, auditLog *audit.Logger) *Server {
	return &Server{
		baseURL:       strings.TrimRight(baseURL, "/"),
		repo:          repo,
		vault:         vault,
		pki:           pkiEngine,
		audit:         auditLog,
		deniedDomains: []string{"dc*", "*.ad.*", "krbtgt*"},
		nonces:        make(map[string]time.Time),
		accounts:      make(map[string]*acmeAccountSession),
		orders:        make(map[string]*acmeOrderSession),
	}
}

// SetPublicProxyFunc registriert den DNS-01 Callback für /acme/public/{dnsProviderID}/directory.
func (s *Server) SetPublicProxyFunc(fn func(ctx context.Context, tenantID, dnsProviderID string, csr *x509.CertificateRequest) (string, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.publicProxyFn = fn
}

// CreateEABProvisionerToken erzeugt ein neues External Account Binding Token (KID + Base64URL HMAC)
// mit strikter Bindung an erlaubte FQDNs/Wildcards, Quell-IPs und Pre-Authorization-Option.
func (s *Server) CreateEABProvisionerToken(scope store.AccessScope, tenantID, subCAID, description string, allowedDomains, allowedCIDRs []string, allowPreauth bool) (*store.EABToken, string, error) {
	tenant, err := s.repo.GetTenant(scope, tenantID)
	if err != nil {
		return nil, "", err
	}
	if len(allowedDomains) == 0 {
		return nil, "", errors.New("EAB-Policy erfordert mindestens eine erlaubte Domain oder Wildcard")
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

// ServeHTTP bedient alle RFC-8555 ACME-Routen unter /acme/{caSlug}/...
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", s.issueNonce())
	w.Header().Set("Cache-Control", "no-store")

	trimmed := strings.TrimPrefix(r.URL.Path, "/acme/")
	parts := strings.Split(strings.Trim(trimmed, "/"), "/")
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
	action := parts[1]

	switch action {
	case "directory":
		s.handleDirectory(w, caSlug)
	case "new-nonce":
		w.WriteHeader(http.StatusNoContent)
	case "new-account":
		s.handleNewAccount(w, r, caSlug)
	case "new-order":
		s.handleNewOrder(w, r, caSlug)
	case "authz":
		if len(parts) >= 3 {
			s.handleAuthz(w, caSlug, parts[2])
		}
	case "finalize":
		if len(parts) >= 3 {
			s.handleFinalize(w, r, caSlug, parts[2])
		}
	case "cert":
		if len(parts) >= 3 {
			s.handleCertDownload(w, parts[2])
		}
	default:
		writeACMEError(w, http.StatusNotFound, "malformed", "unbekannte ACME-Ressource")
	}
}

func (s *Server) handleDirectory(w http.ResponseWriter, caSlug string) {
	prefix := fmt.Sprintf("%s/acme/%s", s.baseURL, caSlug)
	extReq := false
	if strings.HasPrefix(caSlug, "public:") {
		providerID := strings.TrimPrefix(caSlug, "public:")
		prefix = fmt.Sprintf("%s/acme/public/%s", s.baseURL, providerID)
		extReq = true
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"newNonce":   prefix + "/new-nonce",
		"newAccount": prefix + "/new-account",
		"newOrder":   prefix + "/new-order",
		"meta": map[string]any{
			"externalAccountRequired": extReq,
			"website":                 s.baseURL,
		},
	})
}

func (s *Server) handleNewAccount(w http.ResponseWriter, r *http.Request, caSlug string) {
	isPublicProxy := strings.HasPrefix(caSlug, "public:")
	var tenantID, caID string
	if !isPublicProxy {
		ca, err := s.repo.GetCABySlugUnauthenticated(caSlug)
		if err != nil || ca.Status != "active" {
			writeACMEError(w, http.StatusBadRequest, "badCSR", "angegebene Issuing Sub-CA ist nicht aktiv")
			return
		}
		tenantID = ca.TenantID
		caID = ca.ID
	}
	payloadBytes, _, err := unwrapJWS(r)
	if err != nil {
		writeACMEError(w, http.StatusBadRequest, "malformed", err.Error())
		return
	}
	var req struct {
		Contact                []string `json:"contact"`
		TermsOfServiceAgreed   bool     `json:"termsOfServiceAgreed"`
		ExternalAccountBinding *struct {
			Protected string `json:"protected"`
			Payload   string `json:"payload"`
			Signature string `json:"signature"`
		} `json:"externalAccountBinding"`
	}
	if err := json.Unmarshal(payloadBytes, &req); err != nil {
		writeACMEError(w, http.StatusBadRequest, "malformed", "ungültiges Account-JSON")
		return
	}

	acc := &acmeAccountSession{
		ID:       store.NewUUID(),
		TenantID: tenantID,
		CASlug:   caSlug,
	}
	if isPublicProxy && req.ExternalAccountBinding == nil {
		writeACMEError(w, http.StatusUnauthorized, "externalAccountRequired", "Public-ACME-Proxy erfordert ein EAB-Token")
		return
	}

	// Falls EAB mitgeliefert wurde: KID, Quell-IP und HMAC-SHA256 kryptografisch prüfen!
	if req.ExternalAccountBinding != nil {
		protRaw, decErr := base64.RawURLEncoding.DecodeString(req.ExternalAccountBinding.Protected)
		if decErr != nil {
			writeACMEError(w, http.StatusUnauthorized, "unauthorized", "ungültiger EAB-Header")
			return
		}
		var eabHeader struct {
			KID string `json:"kid"`
		}
		_ = json.Unmarshal(protRaw, &eabHeader)
		tok, err := s.repo.FindEABByKID(eabHeader.KID)
		if err != nil || (!isPublicProxy && tok.IssuingCAID != caID) {
			writeACMEError(w, http.StatusUnauthorized, "externalAccountRequired", "EAB-Token unbekannt oder falscher Sub-CA zugeordnet")
			return
		}
		if isPublicProxy && acc.TenantID == "" {
			acc.TenantID = tok.TenantID
		}

		// Quell-IP gegen EAB-CIDRs prüfen
		if len(tok.AllowedSourceCIDRs) > 0 {
			clientIP := auth.ExtractRemoteIP(r)
			if !matchCIDRStrings(clientIP, tok.AllowedSourceCIDRs) {
				writeACMEError(w, http.StatusForbidden, "unauthorized", "Quell-IP ist für dieses EAB-Token nicht freigeschaltet")
				return
			}
		}

		// HMAC-SHA256 Signatur über Protected.Payload verifizieren
		tenant, err := s.repo.GetTenant(store.AccessScope{IsSuperAdmin: true}, tok.TenantID)
		if err != nil {
			writeACMEError(w, http.StatusInternalServerError, "serverInternal", "Mandantenkontext fehlerhaft")
			return
		}
		rawHMAC, err := s.vault.OpenTenantSecret(tok.TenantID, tenant.WrappedDEK, "acme_eab", tok.ID, tok.HMACSecretSealed)
		if err != nil {
			writeACMEError(w, http.StatusInternalServerError, "serverInternal", "EAB-Schlüsselprüfung fehlgeschlagen")
			return
		}
		signingInput := req.ExternalAccountBinding.Protected + "." + req.ExternalAccountBinding.Payload
		mac := hmac.New(sha256.New, rawHMAC)
		mac.Write([]byte(signingInput))
		acrypto.ZeroBytes(rawHMAC)
		expectedSig := mac.Sum(nil)
		gotSig, sigErr := base64.RawURLEncoding.DecodeString(req.ExternalAccountBinding.Signature)
		if sigErr != nil || !hmac.Equal(expectedSig, gotSig) {
			writeACMEError(w, http.StatusUnauthorized, "unauthorized", "ungültige EAB-HMAC-Signatur")
			return
		}

		acc.EABTokenID = tok.ID
		if acc.TenantID == "" {
			acc.TenantID = tok.TenantID
		}
		acc.AllowedDomains = tok.AllowedDomains
		acc.AllowPreauthorized = tok.AllowPreauthorized
	}

	s.mu.Lock()
	s.accounts[acc.ID] = acc
	s.mu.Unlock()

	s.audit.Record(acc.TenantID, "acme-client", r.RemoteAddr, "acme.account_created", "acme_account", acc.ID, map[string]any{
		"eab_used": acc.EABTokenID != "",
		"ca":       caSlug,
	})

	routeBase := fmt.Sprintf("%s/acme/%s", s.baseURL, caSlug)
	if isPublicProxy {
		routeBase = fmt.Sprintf("%s/acme/public/%s", s.baseURL, strings.TrimPrefix(caSlug, "public:"))
	}
	w.Header().Set("Location", fmt.Sprintf("%s/acct/%s", routeBase, acc.ID))
	writeJSON(w, http.StatusCreated, map[string]any{
		"status": "valid",
		"orders": fmt.Sprintf("%s/acct/%s/orders", routeBase, acc.ID),
	})
}

func (s *Server) handleNewOrder(w http.ResponseWriter, r *http.Request, caSlug string) {
	isPublicProxy := strings.HasPrefix(caSlug, "public:")
	var (
		subCAID  string
		tenantID string
	)
	if isPublicProxy {
		if !s.repo.IsPublicACMEEnabled() {
			writeACMEError(w, http.StatusServiceUnavailable, "serverInternal", "Public ACME Modul ist deaktiviert")
			return
		}
		subCAID = strings.TrimPrefix(caSlug, "public:")
	} else {
		ca, err := s.repo.GetCABySlugUnauthenticated(caSlug)
		if err != nil {
			writeACMEError(w, http.StatusNotFound, "malformed", "Sub-CA nicht gefunden")
			return
		}
		subCAID = ca.ID
		tenantID = ca.TenantID
	}
	payloadBytes, kidURL, err := unwrapJWS(r)
	if err != nil {
		writeACMEError(w, http.StatusBadRequest, "malformed", err.Error())
		return
	}
	accID := path.Base(kidURL)

	s.mu.Lock()
	acc, ok := s.accounts[accID]
	s.mu.Unlock()
	if !ok {
		writeACMEError(w, http.StatusUnauthorized, "accountDoesNotExist", "unbekanntes ACME-Konto")
		return
	}

	var req struct {
		Identifiers []acmeIdentifier `json:"identifiers"`
	}
	if err := json.Unmarshal(payloadBytes, &req); err != nil || len(req.Identifiers) == 0 {
		writeACMEError(w, http.StatusBadRequest, "malformed", "keine Identifiers in Order angegeben")
		return
	}

	for _, ident := range req.Identifiers {
		fqdn := strings.ToLower(strings.TrimSpace(ident.Value))
		if acc.EABTokenID != "" {
			if !MatchesDomainPolicy(fqdn, acc.AllowedDomains) {
				writeACMEError(w, http.StatusForbidden, "rejectedIdentifier",
					fmt.Sprintf("Domain %q ist durch die EAB-Policy nicht freigegeben", fqdn))
				return
			}
		} else {
			if MatchesDomainPolicy(fqdn, s.deniedDomains) {
				writeACMEError(w, http.StatusForbidden, "rejectedIdentifier",
					fmt.Sprintf("kritischer Infrastruktur-Name %q erfordert zwingend ein autorisiertes EAB-Token", fqdn))
				return
			}
		}
	}

	orderStatus := "pending"
	if acc.EABTokenID != "" && acc.AllowPreauthorized {
		// Pre-Authorized via EAB: Kein Port 80 auf Synology/Windows-Server nötig!
		orderStatus = "ready"
	}

	if tenantID == "" {
		tenantID = acc.TenantID
	}
	order := &acmeOrderSession{
		ID:          store.NewUUID(),
		AccountID:   acc.ID,
		TenantID:    tenantID,
		SubCAID:     subCAID,
		CASlug:      caSlug,
		Status:      orderStatus,
		Identifiers: req.Identifiers,
		AuthzIDs:    []string{store.NewUUID()},
		Expires:     time.Now().UTC().Add(24 * time.Hour),
	}

	s.mu.Lock()
	s.orders[order.ID] = order
	s.mu.Unlock()

	authzURLs := []string{fmt.Sprintf("%s/acme/%s/authz/%s", s.baseURL, caSlug, order.AuthzIDs[0])}
	w.Header().Set("Location", fmt.Sprintf("%s/acme/%s/order/%s", s.baseURL, caSlug, order.ID))
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":         order.Status,
		"expires":        order.Expires.Format(time.RFC3339),
		"identifiers":    order.Identifiers,
		"authorizations": authzURLs,
		"finalize":       fmt.Sprintf("%s/acme/%s/finalize/%s", s.baseURL, caSlug, order.ID),
	})
}

func (s *Server) handleAuthz(w http.ResponseWriter, caSlug, authzID string) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "valid",
		"challenges": []map[string]any{
			{
				"type":   "http-01",
				"status": "valid",
				"url":    fmt.Sprintf("%s/acme/%s/chall/%s", s.baseURL, caSlug, authzID),
				"token":  authzID,
			},
		},
	})
}

func (s *Server) handleFinalize(w http.ResponseWriter, r *http.Request, caSlug, orderID string) {
	s.mu.Lock()
	order, ok := s.orders[orderID]
	s.mu.Unlock()
	if !ok {
		writeACMEError(w, http.StatusNotFound, "malformed", "Order existiert nicht")
		return
	}

	payloadBytes, _, err := unwrapJWS(r)
	if err != nil {
		writeACMEError(w, http.StatusBadRequest, "malformed", err.Error())
		return
	}
	var req struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(payloadBytes, &req); err != nil || req.CSR == "" {
		writeACMEError(w, http.StatusBadRequest, "badCSR", "CSR fehlt")
		return
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
	if err != nil {
		writeACMEError(w, http.StatusBadRequest, "badCSR", "ungültiges Base64URL-CSR")
		return
	}
	parsedCSR, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		writeACMEError(w, http.StatusBadRequest, "badCSR", err.Error())
		return
	}

	// Sicherstellen, dass CSR keine anderen Domains anfordert als in der autorisierten Order!
	allowedInOrder := make([]string, 0, len(order.Identifiers))
	for _, id := range order.Identifiers {
		allowedInOrder = append(allowedInOrder, id.Value)
	}
	for _, dnsName := range parsedCSR.DNSNames {
		if !MatchesDomainPolicy(dnsName, allowedInOrder) {
			writeACMEError(w, http.StatusForbidden, "badCSR", "CSR enthält nicht autorisierte SAN-Einträge")
			return
		}
	}

	var certFullChain, auditEntityID, auditCN, auditSerial string
	if strings.HasPrefix(order.CASlug, "public:") {
		s.mu.Lock()
		proxyFn := s.publicProxyFn
		s.mu.Unlock()
		if proxyFn == nil {
			writeACMEError(w, http.StatusServiceUnavailable, "serverInternal", "Public-ACME-Proxy Handler nicht konfiguriert")
			return
		}
		chain, pErr := proxyFn(r.Context(), order.TenantID, order.SubCAID, parsedCSR)
		if pErr != nil {
			writeACMEError(w, http.StatusBadGateway, "serverInternal", pErr.Error())
			return
		}
		certFullChain = chain
		auditEntityID = order.ID
		auditCN = parsedCSR.Subject.CommonName
		auditSerial = "public-acme"
	} else {
		issued, err := s.pki.SignACMECSR(order.TenantID, order.SubCAID, parsedCSR, 90)
		if err != nil {
			writeACMEError(w, http.StatusInternalServerError, "serverInternal", err.Error())
			return
		}
		certFullChain = issued.CertPEM + issued.ChainPEM
		auditEntityID = issued.ID
		auditCN = issued.CommonName
		auditSerial = issued.SerialNumber
	}

	s.mu.Lock()
	order.Status = "valid"
	order.CertPEM = certFullChain
	s.mu.Unlock()

	s.audit.Record(order.TenantID, "acme-client", r.RemoteAddr, "acme.cert_issued", "certificate", auditEntityID, map[string]any{
		"cn":     auditCN,
		"serial": auditSerial,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "valid",
		"identifiers": order.Identifiers,
		"certificate": fmt.Sprintf("%s/acme/%s/cert/%s", s.baseURL, caSlug, order.ID),
	})
}

func (s *Server) handleCertDownload(w http.ResponseWriter, orderID string) {
	s.mu.Lock()
	order, ok := s.orders[orderID]
	s.mu.Unlock()
	if !ok || order.CertPEM == "" {
		http.Error(w, "certificate not ready", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(order.CertPEM))
}

// MatchesDomainPolicy prüft FQDNs gegen exakte Namen und Wildcard-Muster (z. B. *.app.intern.lan oder dc*).
func MatchesDomainPolicy(fqdn string, patterns []string) bool {
	fqdn = strings.ToLower(strings.TrimSpace(fqdn))
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "*" || p == fqdn {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:] // .app.intern.lan
			if strings.HasSuffix(fqdn, suffix) && len(fqdn) > len(suffix) {
				return true
			}
		}
		if strings.HasSuffix(p, "*") {
			prefix := strings.TrimSuffix(p, "*")
			if strings.HasPrefix(fqdn, prefix) {
				return true
			}
		}
	}
	return false
}

func (s *Server) issueNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	n := base64.RawURLEncoding.EncodeToString(b)
	s.mu.Lock()
	s.nonces[n] = time.Now().Add(15 * time.Minute)
	s.mu.Unlock()
	return n
}

func unwrapJWS(r *http.Request) (payload []byte, kid string, err error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 128*1024))
	if err != nil {
		return nil, "", err
	}
	var jws struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(body, &jws); err != nil {
		return nil, "", errors.New("ungültiger JWS-Body")
	}
	protBytes, err := base64.RawURLEncoding.DecodeString(jws.Protected)
	if err != nil {
		return nil, "", errors.New("ungültiges JWS-Protected-Feld")
	}
	var header struct {
		KID string `json:"kid"`
	}
	_ = json.Unmarshal(protBytes, &header)
	if jws.Payload == "" {
		return []byte("{}"), header.KID, nil // POST-as-GET
	}
	pl, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	return pl, header.KID, err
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

func writeACMEError(w http.ResponseWriter, code int, errType, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":   "urn:ietf:params:acme:error:" + errType,
		"detail": detail,
		"status": code,
	})
}
