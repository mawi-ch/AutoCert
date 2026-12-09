package api

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/pki"
)

// Prüfergebnis einer Zertifikatsprüfung. Die Oberfläche übersetzt ID + Status über vault.check_<id>_<status>.
type certCheck struct {
	ID     string            `json:"id"`
	Status string            `json:"status"` // ok, warn, fail, info
	Args   map[string]string `json:"args,omitempty"`
}

type certSummary struct {
	Subject    string    `json:"subject"`
	Issuer     string    `json:"issuer"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	Serial     string    `json:"serial"`
	SHA256     string    `json:"sha256"`
	Key        string    `json:"key"`
	Signature  string    `json:"signature"`
	IsCA       bool      `json:"is_ca"`
	SelfSigned bool      `json:"self_signed"`
}

type certInspection struct {
	Leaf        certSummary   `json:"leaf"`
	SANDNS      []string      `json:"san_dns,omitempty"`
	SANIPs      []string      `json:"san_ips,omitempty"`
	SANEmails   []string      `json:"san_emails,omitempty"`
	KeyUsage    []string      `json:"key_usage,omitempty"`
	ExtKeyUsage []string      `json:"ext_key_usage,omitempty"`
	CRLURLs     []string      `json:"crl_urls,omitempty"`
	OCSPURLs    []string      `json:"ocsp_urls,omitempty"`
	AIAURLs     []string      `json:"aia_urls,omitempty"`
	Chain       []certSummary `json:"chain"`
	Checks      []certCheck   `json:"checks"`

	leaf   *x509.Certificate
	issuer *x509.Certificate
}

type inspectInput struct {
	CertPEM, ChainPEM string
	TenantCAPEMs      []string // Zertifikate der CAs des Mandanten (ergänzen die Kette)
	UseSystemRoots    bool     // öffentliche/importierte Zertifikate: auch gegen den System-Pool prüfen
	KeyPEM            []byte   // nil = Schlüssel nicht im Tresor
	Internal          bool     // von der internen CA ausgestellt: CDP erwartet
	Revoked           bool
	Now               time.Time
}

func parsePEMCerts(s string) []*x509.Certificate {
	var out []*x509.Certificate
	rest := []byte(s)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

func keyDescription(pub any) (string, int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA " + strconv.Itoa(k.N.BitLen()), k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name, k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	}
	return "unknown", 0
}

func summarize(c *x509.Certificate) certSummary {
	sum := sha256.Sum256(c.Raw)
	key, _ := keyDescription(c.PublicKey)
	return certSummary{
		Subject: c.Subject.String(), Issuer: c.Issuer.String(),
		NotBefore: c.NotBefore, NotAfter: c.NotAfter,
		Serial: strings.ToUpper(c.SerialNumber.Text(16)), SHA256: strings.ToUpper(hex.EncodeToString(sum[:])),
		Key: key, Signature: c.SignatureAlgorithm.String(), IsCA: c.IsCA,
		SelfSigned: c.CheckSignatureFrom(c) == nil && c.Subject.String() == c.Issuer.String(),
	}
}

var keyUsageNames = []struct {
	bit  x509.KeyUsage
	name string
}{
	{x509.KeyUsageDigitalSignature, "digitalSignature"}, {x509.KeyUsageContentCommitment, "contentCommitment"},
	{x509.KeyUsageKeyEncipherment, "keyEncipherment"}, {x509.KeyUsageDataEncipherment, "dataEncipherment"},
	{x509.KeyUsageKeyAgreement, "keyAgreement"}, {x509.KeyUsageCertSign, "keyCertSign"}, {x509.KeyUsageCRLSign, "cRLSign"},
}

var extKeyUsageNames = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageAny: "any", x509.ExtKeyUsageServerAuth: "serverAuth", x509.ExtKeyUsageClientAuth: "clientAuth",
	x509.ExtKeyUsageCodeSigning: "codeSigning", x509.ExtKeyUsageEmailProtection: "emailProtection",
	x509.ExtKeyUsageTimeStamping: "timeStamping", x509.ExtKeyUsageOCSPSigning: "OCSPSigning",
}

func isLoopbackURL(u string) bool {
	p, err := url.Parse(u)
	if err != nil {
		return false
	}
	h := p.Hostname()
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// inspectCertificate liest Details und Kette und führt die Offline-Prüfungen aus.
func inspectCertificate(in inspectInput) (*certInspection, error) {
	certs := parsePEMCerts(in.CertPEM)
	if len(certs) == 0 {
		return nil, fmt.Errorf("kein Zertifikat im PEM")
	}
	leaf := certs[0]
	res := &certInspection{
		Leaf: summarize(leaf), SANDNS: leaf.DNSNames, SANEmails: leaf.EmailAddresses,
		CRLURLs: leaf.CRLDistributionPoints, OCSPURLs: leaf.OCSPServer, AIAURLs: leaf.IssuingCertificateURL,
		leaf: leaf,
	}
	for _, ip := range leaf.IPAddresses {
		res.SANIPs = append(res.SANIPs, ip.String())
	}
	for _, ku := range keyUsageNames {
		if leaf.KeyUsage&ku.bit != 0 {
			res.KeyUsage = append(res.KeyUsage, ku.name)
		}
	}
	for _, eku := range leaf.ExtKeyUsage {
		if n, ok := extKeyUsageNames[eku]; ok {
			res.ExtKeyUsage = append(res.ExtKeyUsage, n)
		}
	}
	add := func(id, status string, args map[string]string) {
		res.Checks = append(res.Checks, certCheck{ID: id, Status: status, Args: args})
	}

	// 1. Kette: Zwischen-CAs aus chain_pem und den Mandanten-CAs, Wurzeln = selbstsignierte davon (+ System-Pool).
	inter, roots := x509.NewCertPool(), x509.NewCertPool()
	pool := append(parsePEMCerts(in.ChainPEM), certs[1:]...)
	for _, p := range in.TenantCAPEMs {
		pool = append(pool, parsePEMCerts(p)...)
	}
	hasRoot := false
	for _, c := range pool {
		if summarize(c).SelfSigned {
			roots.AddCert(c)
			hasRoot = true
		} else {
			inter.AddCert(c)
		}
	}
	// Ablauf prüft Punkt 2; die Kette wird zu einem Zeitpunkt geprüft, an dem das Blatt gültig ist.
	at := in.Now
	if at.After(leaf.NotAfter) {
		at = leaf.NotAfter.Add(-time.Minute)
	}
	if at.Before(leaf.NotBefore) {
		at = leaf.NotBefore.Add(time.Minute)
	}
	opts := x509.VerifyOptions{Intermediates: inter, Roots: roots, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	var chains [][]*x509.Certificate
	var verr error
	if hasRoot {
		chains, verr = leaf.Verify(opts)
	}
	if (!hasRoot || verr != nil) && in.UseSystemRoots {
		opts.Roots = nil // System-Pool
		chains, verr = leaf.Verify(opts)
	} else if !hasRoot && verr == nil {
		verr = fmt.Errorf("keine Wurzel-CA bekannt")
	}
	if verr == nil && len(chains) > 0 {
		for _, c := range chains[0][1:] {
			res.Chain = append(res.Chain, summarize(c))
		}
		if len(chains[0]) > 1 {
			res.issuer = chains[0][1]
		}
		add("chain", "ok", map[string]string{"length": strconv.Itoa(len(chains[0]))})
	} else {
		for _, c := range append(certs[1:], parsePEMCerts(in.ChainPEM)...) {
			res.Chain = append(res.Chain, summarize(c))
		}
		msg := "unknown"
		if verr != nil {
			msg = verr.Error()
		}
		add("chain", "fail", map[string]string{"error": msg})
	}

	// 2. Gültigkeit.
	days := int(leaf.NotAfter.Sub(in.Now).Hours() / 24)
	switch {
	case in.Now.Before(leaf.NotBefore):
		add("not_yet_valid", "fail", map[string]string{"date": leaf.NotBefore.Format("2006-01-02")})
	case in.Now.After(leaf.NotAfter):
		add("validity", "fail", map[string]string{"date": leaf.NotAfter.Format("2006-01-02")})
	case days <= 21:
		add("validity", "warn", map[string]string{"days": strconv.Itoa(days)})
	default:
		add("validity", "ok", map[string]string{"days": strconv.Itoa(days)})
	}

	// 3. Schlüssel passt zum Zertifikat.
	if in.KeyPEM == nil {
		add("key_match", "info", nil)
	} else if signer, err := pki.ParsePrivateKeyPEM(in.KeyPEM); err != nil {
		add("key_match", "fail", nil)
	} else if eq, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool }); ok && eq.Equal(leaf.PublicKey) {
		add("key_match", "ok", nil)
	} else {
		add("key_match", "fail", nil)
	}

	// 4. Schlüsselstärke und Signaturalgorithmus.
	key, bits := keyDescription(leaf.PublicKey)
	switch {
	case leaf.SignatureAlgorithm == x509.SHA1WithRSA || leaf.SignatureAlgorithm == x509.ECDSAWithSHA1 || leaf.SignatureAlgorithm == x509.MD5WithRSA:
		add("strength", "fail", map[string]string{"key": key, "sig": leaf.SignatureAlgorithm.String()})
	case strings.HasPrefix(key, "RSA") && bits < 2048:
		add("strength", "fail", map[string]string{"key": key, "sig": leaf.SignatureAlgorithm.String()})
	default:
		add("strength", "ok", map[string]string{"key": key, "sig": leaf.SignatureAlgorithm.String()})
	}

	// 5. Sperr-URLs: localhost ist für Clients unerreichbar; interne Zertifikate brauchen eine CDP.
	var loop []string
	for _, u := range append(append(append([]string{}, leaf.CRLDistributionPoints...), leaf.OCSPServer...), leaf.IssuingCertificateURL...) {
		if isLoopbackURL(u) {
			loop = append(loop, u)
		}
	}
	switch {
	case len(loop) > 0:
		add("revocation_urls", "warn", map[string]string{"url": loop[0]})
	case in.Internal && len(leaf.CRLDistributionPoints) == 0:
		add("revocation_urls", "warn", map[string]string{"url": "-"})
	case len(leaf.CRLDistributionPoints)+len(leaf.OCSPServer) == 0:
		add("revocation_urls", "info", nil)
	default:
		add("revocation_urls", "ok", nil)
	}

	// 6. Lokaler Sperrstatus.
	if in.Revoked {
		add("revoked", "fail", nil)
	} else {
		add("revoked", "ok", nil)
	}
	return res, nil
}

// checkCRLOnline lädt die erste HTTP(S)-CDP und sucht die Seriennummer. Nur mit monitoring:probe (Netzwerkzugriff aus Serversicht).
func checkCRLOnline(ctx context.Context, client *http.Client, res *certInspection) certCheck {
	var src string
	for _, u := range res.leaf.CRLDistributionPoints {
		if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
			src = u
			break
		}
	}
	if src == "" {
		return certCheck{ID: "crl_online", Status: "info"}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return certCheck{ID: "crl_online", Status: "warn", Args: map[string]string{"url": src, "error": err.Error()}}
	}
	resp, err := client.Do(req)
	if err != nil {
		return certCheck{ID: "crl_online", Status: "warn", Args: map[string]string{"url": src, "error": err.Error()}}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return certCheck{ID: "crl_online", Status: "warn", Args: map[string]string{"url": src, "error": resp.Status}}
	}
	der, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err == nil {
		if b, _ := pem.Decode(der); b != nil {
			der = b.Bytes
		}
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return certCheck{ID: "crl_online", Status: "warn", Args: map[string]string{"url": src, "error": "CRL nicht lesbar"}}
	}
	if res.issuer != nil && crl.CheckSignatureFrom(res.issuer) != nil {
		return certCheck{ID: "crl_online", Status: "fail", Args: map[string]string{"url": src, "error": "Signatur der CRL ungültig"}}
	}
	for _, e := range crl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(res.leaf.SerialNumber) == 0 {
			return certCheck{ID: "crl_online", Status: "fail", Args: map[string]string{"url": src}}
		}
	}
	return certCheck{ID: "crl_online", Status: "ok", Args: map[string]string{"url": src, "next": crl.NextUpdate.Format("2006-01-02 15:04")}}
}
