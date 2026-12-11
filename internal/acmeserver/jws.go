package acmeserver

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// acmeErr is an RFC 8555 problem (urn:ietf:params:acme:error:<type>).
type acmeErr struct {
	code   int
	typ    string
	detail string
}

func newErr(code int, typ, detail string) *acmeErr { return &acmeErr{code, typ, detail} }

// jwsRequest is a verified ACME request: signature, nonce and URL match.
type jwsRequest struct {
	payload    []byte // nil for POST-as-GET
	url        string // protected "url" header value
	key        crypto.PublicKey
	thumbprint string
	jwkRaw     json.RawMessage     // only for new-account
	acc        *acmeAccountSession // only for kid requests
}

type badAlgErr struct{ msg string }

func (e badAlgErr) Error() string { return e.msg }

func canonicalHTTPURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return strings.TrimSpace(raw)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	} else {
		u.Host = host
	}
	return u.String()
}

func (s *Server) urlMatches(headerURL string, r *http.Request) bool {
	if strings.TrimSpace(headerURL) == "" {
		return false
	}
	got := canonicalHTTPURL(headerURL)
	reqURI := r.URL.RequestURI()
	if got == canonicalHTTPURL(s.baseURL+reqURI) {
		return true
	}
	// Support TLS-terminating reverse proxies where the external host differs from internal s.baseURL.
	if r.Host != "" && got == canonicalHTTPURL("https://"+r.Host+reqURI) {
		return true
	}
	return false
}

// readJWS fully verifies an RFC 8555 request (§6.2–6.5). withJWK=true only for new-account.
func (s *Server) readJWS(w http.ResponseWriter, r *http.Request, caSlug string, withJWK bool) (*jwsRequest, *acmeErr) {
	return s.readJWSMode(w, r, caSlug, withJWK, !withJWK)
}

// readJWSFlex verifies an RFC 8555 request allowing either jwk or kid (RFC 8555 §7.6 revokeCert).
func (s *Server) readJWSFlex(w http.ResponseWriter, r *http.Request, caSlug string) (*jwsRequest, *acmeErr) {
	return s.readJWSMode(w, r, caSlug, true, true)
}

func (s *Server) readJWSMode(w http.ResponseWriter, r *http.Request, caSlug string, allowJWK, allowKID bool) (*jwsRequest, *acmeErr) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		return nil, newErr(http.StatusMethodNotAllowed, "malformed", "ACME resources require POST")
	}
	mt, _, mErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mErr != nil || !strings.EqualFold(mt, "application/jose+json") {
		return nil, newErr(http.StatusUnsupportedMediaType, "malformed", "Content-Type must be application/jose+json")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 128*1024))
	if err != nil {
		return nil, newErr(http.StatusBadRequest, "malformed", "body not readable")
	}
	var jws struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(body, &jws); err != nil {
		return nil, newErr(http.StatusBadRequest, "malformed", "invalid JWS body")
	}
	protRaw, err := base64.RawURLEncoding.DecodeString(jws.Protected)
	if err != nil {
		return nil, newErr(http.StatusBadRequest, "malformed", "invalid JWS protected field")
	}
	var h struct {
		Alg   string          `json:"alg"`
		Nonce string          `json:"nonce"`
		URL   string          `json:"url"`
		KID   string          `json:"kid"`
		JWK   json.RawMessage `json:"jwk"`
	}
	if err := json.Unmarshal(protRaw, &h); err != nil {
		return nil, newErr(http.StatusBadRequest, "malformed", "invalid JWS header")
	}
	if !s.consumeNonce(h.Nonce) {
		return nil, newErr(http.StatusBadRequest, "badNonce", "nonce unknown, expired or already used")
	}
	if !s.urlMatches(h.URL, r) {
		return nil, newErr(http.StatusUnauthorized, "unauthorized", "JWS URL does not match the request")
	}

	out := &jwsRequest{url: h.URL}
	switch {
	case allowJWK && len(h.JWK) > 0 && h.KID == "":
		out.key, out.thumbprint, err = parseJWK(h.JWK)
		if err != nil {
			return nil, newErr(http.StatusBadRequest, "badPublicKey", err.Error())
		}
		out.jwkRaw = h.JWK
	case allowKID && h.KID != "" && len(h.JWK) == 0:
		// The account must have been created under exactly this source.
		accID, inDir := strings.CutPrefix(h.KID, s.base(caSlug)+"/acct/")
		if !inDir && r.Host != "" {
			prefix := canonicalHTTPURL(s.base(caSlug) + "/acct/")
			if strings.HasPrefix(canonicalHTTPURL(h.KID), prefix) {
				accID = strings.TrimPrefix(canonicalHTTPURL(h.KID), prefix)
				inDir = accID != "" && !strings.Contains(accID, "/")
			} else if idx := strings.Index(h.KID, "/acct/"); idx >= 0 {
				cand := h.KID[idx+len("/acct/"):]
				if cand != "" && !strings.Contains(cand, "/") && strings.HasPrefix(canonicalHTTPURL(h.KID[:idx]), canonicalHTTPURL("https://"+r.Host+"/acme/")) {
					accID = cand
					inDir = true
				}
			}
		}
		if !inDir {
			return nil, newErr(http.StatusUnauthorized, "accountDoesNotExist", "account does not belong to this directory")
		}
		acc := s.loadAccount(accID)
		if acc == nil || acc.CASlug != caSlug {
			return nil, newErr(http.StatusUnauthorized, "accountDoesNotExist", "unknown ACME account")
		}
		s.mu.Lock()
		deactivated, key, thumb := acc.Deactivated, acc.Key, acc.Thumbprint
		s.mu.Unlock()
		if deactivated {
			return nil, newErr(http.StatusUnauthorized, "unauthorized", "account has been deactivated")
		}
		out.acc, out.key, out.thumbprint = acc, key, thumb
	default:
		return nil, newErr(http.StatusBadRequest, "malformed", "JWS requires valid jwk or kid header")
	}

	sig, err := base64.RawURLEncoding.DecodeString(jws.Signature)
	if err != nil {
		return nil, newErr(http.StatusBadRequest, "malformed", "invalid JWS signature")
	}
	if err := verifyJWS(h.Alg, out.key, []byte(jws.Protected+"."+jws.Payload), sig); err != nil {
		var ae badAlgErr
		if errors.As(err, &ae) {
			return nil, newErr(http.StatusBadRequest, "badSignatureAlgorithm", err.Error())
		}
		return nil, newErr(http.StatusUnauthorized, "unauthorized", err.Error())
	}
	if jws.Payload != "" {
		if out.payload, err = base64.RawURLEncoding.DecodeString(jws.Payload); err != nil {
			return nil, newErr(http.StatusBadRequest, "malformed", "invalid JWS payload")
		}
	}
	return out, nil
}

// verifyInnerJWS validates the inner JWS of a keyChange request (RFC 8555 §7.3.5):
// it must embed jwk (no kid), omit nonce, and match the outer request URL.
func (s *Server) verifyInnerJWS(raw []byte, outerURL string, r *http.Request) (*jwsRequest, *acmeErr) {
	var jws struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(raw, &jws); err != nil {
		return nil, newErr(http.StatusBadRequest, "malformed", "invalid inner JWS")
	}
	protRaw, err := base64.RawURLEncoding.DecodeString(jws.Protected)
	if err != nil {
		return nil, newErr(http.StatusBadRequest, "malformed", "invalid inner JWS protected header")
	}
	var h struct {
		Alg   string          `json:"alg"`
		Nonce string          `json:"nonce"`
		URL   string          `json:"url"`
		KID   string          `json:"kid"`
		JWK   json.RawMessage `json:"jwk"`
	}
	if err := json.Unmarshal(protRaw, &h); err != nil || len(h.JWK) == 0 || h.KID != "" || h.Nonce != "" {
		return nil, newErr(http.StatusBadRequest, "malformed", "inner keyChange JWS must include jwk and omit kid and nonce")
	}
	if canonicalHTTPURL(h.URL) != canonicalHTTPURL(outerURL) || !s.urlMatches(h.URL, r) {
		return nil, newErr(http.StatusBadRequest, "malformed", "inner keyChange JWS url must match outer request url")
	}
	key, thumb, err := parseJWK(h.JWK)
	if err != nil {
		return nil, newErr(http.StatusBadRequest, "badPublicKey", err.Error())
	}
	sig, err := base64.RawURLEncoding.DecodeString(jws.Signature)
	if err != nil {
		return nil, newErr(http.StatusBadRequest, "malformed", "invalid inner JWS signature")
	}
	if err := verifyJWS(h.Alg, key, []byte(jws.Protected+"."+jws.Payload), sig); err != nil {
		var ae badAlgErr
		if errors.As(err, &ae) {
			return nil, newErr(http.StatusBadRequest, "badSignatureAlgorithm", err.Error())
		}
		return nil, newErr(http.StatusUnauthorized, "unauthorized", err.Error())
	}
	payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil {
		return nil, newErr(http.StatusBadRequest, "malformed", "invalid inner JWS payload")
	}
	return &jwsRequest{
		payload:    payload,
		url:        h.URL,
		key:        key,
		thumbprint: thumb,
		jwkRaw:     h.JWK,
	}, nil
}

// parseJWK reads a public EC (P-256/P-384/P-521), Ed25519 (OKP), or RSA key (>= 2048 bits)
// and returns the RFC 7638 thumbprint.
func parseJWK(raw json.RawMessage) (crypto.PublicKey, string, error) {
	var k struct{ Kty, Crv, X, Y, N, E string }
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, "", errors.New("invalid JWK")
	}
	b64 := base64.RawURLEncoding
	var (
		pub   crypto.PublicKey
		canon string
	)
	switch k.Kty {
	case "EC":
		var curve elliptic.Curve
		size := 0
		switch k.Crv {
		case "P-256":
			curve, size = elliptic.P256(), 32
		case "P-384":
			curve, size = elliptic.P384(), 48
		case "P-521":
			curve, size = elliptic.P521(), 66
		default:
			return nil, "", fmt.Errorf("curve %q not supported", k.Crv)
		}
		x, errX := b64.DecodeString(k.X)
		y, errY := b64.DecodeString(k.Y)
		if errX != nil || errY != nil || len(x) != size || len(y) != size {
			return nil, "", errors.New("invalid EC coordinates")
		}
		ec, err := ecdsa.ParseUncompressedPublicKey(curve, append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil, "", errors.New("EC point is not on the curve")
		}
		pub = ec
		canon = fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, k.Crv, k.X, k.Y)
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, "", fmt.Errorf("curve %q not supported", k.Crv)
		}
		x, errX := b64.DecodeString(k.X)
		if errX != nil || len(x) != ed25519.PublicKeySize {
			return nil, "", errors.New("invalid Ed25519 public key")
		}
		pub = ed25519.PublicKey(x)
		canon = fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":%q}`, k.X)
	case "RSA":
		n, errN := b64.DecodeString(k.N)
		e, errE := b64.DecodeString(k.E)
		if errN != nil || errE != nil || len(e) == 0 || len(e) > 4 {
			return nil, "", errors.New("invalid RSA key")
		}
		rk := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if rk.N.BitLen() < 2048 || rk.N.BitLen() > 8192 || rk.E < 3 || rk.E%2 == 0 {
			return nil, "", errors.New("RSA key must be 2048..8192 bits with an odd exponent >= 3")
		}
		pub = rk
		canon = fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, k.E, k.N)
	default:
		return nil, "", fmt.Errorf("key type %q not supported", k.Kty)
	}
	sum := sha256.Sum256([]byte(canon))
	return pub, b64.EncodeToString(sum[:]), nil
}

func verifyJWS(alg string, key crypto.PublicKey, input, sig []byte) error {
	bad := errors.New("invalid JWS signature")
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		var digest []byte
		switch {
		case alg == "ES256" && k.Curve == elliptic.P256():
			d := sha256.Sum256(input)
			digest = d[:]
		case alg == "ES384" && k.Curve == elliptic.P384():
			d := sha512.Sum384(input)
			digest = d[:]
		case alg == "ES512" && k.Curve == elliptic.P521():
			d := sha512.Sum512(input)
			digest = d[:]
		default:
			return badAlgErr{fmt.Sprintf("algorithm %q does not match the key", alg)}
		}
		half := len(sig) / 2
		if len(sig) != 2*((k.Curve.Params().BitSize+7)/8) {
			return bad
		}
		if !ecdsa.Verify(k, digest, new(big.Int).SetBytes(sig[:half]), new(big.Int).SetBytes(sig[half:])) {
			return bad
		}
	case ed25519.PublicKey:
		if alg != "EdDSA" {
			return badAlgErr{fmt.Sprintf("algorithm %q does not match the key", alg)}
		}
		if !ed25519.Verify(k, input, sig) {
			return bad
		}
	case *rsa.PublicKey:
		var (
			hashAlg crypto.Hash
			digest  []byte
			pss     bool
		)
		switch alg {
		case "RS256":
			d := sha256.Sum256(input)
			hashAlg, digest = crypto.SHA256, d[:]
		case "RS384":
			d := sha512.Sum384(input)
			hashAlg, digest = crypto.SHA384, d[:]
		case "RS512":
			d := sha512.Sum512(input)
			hashAlg, digest = crypto.SHA512, d[:]
		case "PS256":
			d := sha256.Sum256(input)
			hashAlg, digest, pss = crypto.SHA256, d[:], true
		case "PS384":
			d := sha512.Sum384(input)
			hashAlg, digest, pss = crypto.SHA384, d[:], true
		case "PS512":
			d := sha512.Sum512(input)
			hashAlg, digest, pss = crypto.SHA512, d[:], true
		default:
			return badAlgErr{fmt.Sprintf("algorithm %q does not match the key", alg)}
		}
		if pss {
			if rsa.VerifyPSS(k, hashAlg, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil {
				return bad
			}
		} else if rsa.VerifyPKCS1v15(k, hashAlg, digest, sig) != nil {
			return bad
		}
	default:
		return bad
	}
	return nil
}

func (s *Server) consumeNonce(n string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.nonces[n]
	delete(s.nonces, n)
	return ok && s.now().Before(exp)
}

// base is the base URL of a source: /acme/<slug> or /acme/public/<dnsProviderID>.
func (s *Server) base(caSlug string) string {
	base := canonicalHTTPURL(s.baseURL)
	if dp, ok := strings.CutPrefix(caSlug, "public:"); ok {
		return base + "/acme/public/" + dp
	}
	return base + "/acme/" + caSlug
}
