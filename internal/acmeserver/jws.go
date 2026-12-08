package acmeserver

import (
	"crypto"
	"crypto/ecdsa"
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
	"net/http"
	"strings"
)

// acmeErr ist ein RFC-8555-Problem (urn:ietf:params:acme:error:<Typ>).
type acmeErr struct {
	code   int
	typ    string
	detail string
}

func newErr(code int, typ, detail string) *acmeErr { return &acmeErr{code, typ, detail} }

// jwsRequest ist eine geprüfte ACME-Anfrage: Signatur, Nonce und URL stimmen.
type jwsRequest struct {
	payload    []byte // nil bei POST-as-GET
	key        crypto.PublicKey
	thumbprint string
	jwkRaw     json.RawMessage     // nur bei new-account
	acc        *acmeAccountSession // nur bei kid-Anfragen
}

// readJWS prüft eine RFC-8555-Anfrage vollständig (§6.2–6.5). withJWK=true nur für new-account.
func (s *Server) readJWS(r *http.Request, caSlug string, withJWK bool) (*jwsRequest, *acmeErr) {
	if r.Method != http.MethodPost {
		return nil, newErr(http.StatusMethodNotAllowed, "malformed", "ACME-Ressourcen erwarten POST")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 128*1024))
	if err != nil {
		return nil, newErr(http.StatusBadRequest, "malformed", "Body nicht lesbar")
	}
	var jws struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(body, &jws); err != nil {
		return nil, newErr(http.StatusBadRequest, "malformed", "ungültiger JWS-Body")
	}
	protRaw, err := base64.RawURLEncoding.DecodeString(jws.Protected)
	if err != nil {
		return nil, newErr(http.StatusBadRequest, "malformed", "ungültiges JWS-Protected-Feld")
	}
	var h struct {
		Alg   string          `json:"alg"`
		Nonce string          `json:"nonce"`
		URL   string          `json:"url"`
		KID   string          `json:"kid"`
		JWK   json.RawMessage `json:"jwk"`
	}
	if err := json.Unmarshal(protRaw, &h); err != nil {
		return nil, newErr(http.StatusBadRequest, "malformed", "ungültiger JWS-Header")
	}
	if !s.consumeNonce(h.Nonce) {
		return nil, newErr(http.StatusBadRequest, "badNonce", "Nonce unbekannt, abgelaufen oder bereits verwendet")
	}
	if h.URL != s.baseURL+r.URL.Path {
		return nil, newErr(http.StatusUnauthorized, "unauthorized", "JWS-URL passt nicht zur Anfrage")
	}

	out := &jwsRequest{}
	switch {
	case withJWK && len(h.JWK) > 0 && h.KID == "":
		out.key, out.thumbprint, err = parseJWK(h.JWK)
		if err != nil {
			return nil, newErr(http.StatusBadRequest, "badPublicKey", err.Error())
		}
		out.jwkRaw = h.JWK
	case !withJWK && h.KID != "" && len(h.JWK) == 0:
		// Das Konto muss unter genau dieser Quelle angelegt worden sein.
		accID, inDir := strings.CutPrefix(h.KID, s.base(caSlug)+"/acct/")
		if !inDir {
			return nil, newErr(http.StatusUnauthorized, "accountDoesNotExist", "Konto gehört nicht zu diesem Verzeichnis")
		}
		s.mu.Lock()
		acc, ok := s.accounts[accID]
		s.mu.Unlock()
		if !ok || acc.CASlug != caSlug {
			return nil, newErr(http.StatusUnauthorized, "accountDoesNotExist", "unbekanntes ACME-Konto")
		}
		out.acc, out.key, out.thumbprint = acc, acc.Key, acc.Thumbprint
	default:
		return nil, newErr(http.StatusBadRequest, "malformed", "JWS braucht entweder jwk (new-account) oder kid")
	}

	sig, err := base64.RawURLEncoding.DecodeString(jws.Signature)
	if err != nil {
		return nil, newErr(http.StatusBadRequest, "malformed", "ungültige JWS-Signatur")
	}
	if err := verifyJWS(h.Alg, out.key, []byte(jws.Protected+"."+jws.Payload), sig); err != nil {
		return nil, newErr(http.StatusUnauthorized, "unauthorized", err.Error())
	}
	if jws.Payload != "" {
		if out.payload, err = base64.RawURLEncoding.DecodeString(jws.Payload); err != nil {
			return nil, newErr(http.StatusBadRequest, "malformed", "ungültiger JWS-Payload")
		}
	}
	return out, nil
}

// parseJWK liest einen öffentlichen EC- (P-256/P-384) oder RSA-Schlüssel (≥ 2048 Bit) und liefert den RFC-7638-Thumbprint.
func parseJWK(raw json.RawMessage) (crypto.PublicKey, string, error) {
	var k struct{ Kty, Crv, X, Y, N, E string }
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, "", errors.New("ungültiger JWK")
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
		default:
			return nil, "", fmt.Errorf("Kurve %q nicht unterstützt", k.Crv)
		}
		x, errX := b64.DecodeString(k.X)
		y, errY := b64.DecodeString(k.Y)
		if errX != nil || errY != nil || len(x) != size || len(y) != size {
			return nil, "", errors.New("ungültige EC-Koordinaten")
		}
		ec, err := ecdsa.ParseUncompressedPublicKey(curve, append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil, "", errors.New("EC-Punkt liegt nicht auf der Kurve")
		}
		pub = ec
		canon = fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, k.Crv, k.X, k.Y)
	case "RSA":
		n, errN := b64.DecodeString(k.N)
		e, errE := b64.DecodeString(k.E)
		if errN != nil || errE != nil || len(e) == 0 || len(e) > 4 {
			return nil, "", errors.New("ungültiger RSA-Schlüssel")
		}
		rk := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if rk.N.BitLen() < 2048 || rk.E < 3 {
			return nil, "", errors.New("RSA-Schlüssel zu schwach (mind. 2048 Bit)")
		}
		pub = rk
		canon = fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, k.E, k.N)
	default:
		return nil, "", fmt.Errorf("Schlüsseltyp %q nicht unterstützt", k.Kty)
	}
	sum := sha256.Sum256([]byte(canon))
	return pub, b64.EncodeToString(sum[:]), nil
}

func verifyJWS(alg string, key crypto.PublicKey, input, sig []byte) error {
	bad := errors.New("ungültige JWS-Signatur")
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
		default:
			return fmt.Errorf("Algorithmus %q passt nicht zum Schlüssel", alg)
		}
		half := len(sig) / 2
		if len(sig) != 2*((k.Curve.Params().BitSize+7)/8) {
			return bad
		}
		if !ecdsa.Verify(k, digest, new(big.Int).SetBytes(sig[:half]), new(big.Int).SetBytes(sig[half:])) {
			return bad
		}
	case *rsa.PublicKey:
		if alg != "RS256" {
			return fmt.Errorf("Algorithmus %q passt nicht zum Schlüssel", alg)
		}
		d := sha256.Sum256(input)
		if rsa.VerifyPKCS1v15(k, crypto.SHA256, d[:], sig) != nil {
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

// base ist die Basis-URL einer Quelle: /acme/<slug> bzw. /acme/public/<dnsProviderID>.
func (s *Server) base(caSlug string) string {
	if dp, ok := strings.CutPrefix(caSlug, "public:"); ok {
		return s.baseURL + "/acme/public/" + dp
	}
	return s.baseURL + "/acme/" + caSlug
}
