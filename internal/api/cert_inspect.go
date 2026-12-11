package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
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

	"github.com/mawi-ch/AutoCert/internal/monitor"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"golang.org/x/crypto/ocsp"
)

// Result of a certificate check. The UI translates ID + status via vault.check_<id>_<status>.
type certCheck struct {
	ID     string            `json:"id"`
	Status string            `json:"status"` // ok, warn, fail, info
	Args   map[string]string `json:"args,omitempty"`
}

type certSummary struct {
	Subject        string    `json:"subject"`
	Issuer         string    `json:"issuer"`
	NotBefore      time.Time `json:"not_before"`
	NotAfter       time.Time `json:"not_after"`
	Serial         string    `json:"serial"`
	SHA256         string    `json:"sha256"`
	SHA1           string    `json:"sha1"`
	SPKISHA256B64  string    `json:"spki_sha256_b64"`
	SPKISHA256Hex  string    `json:"spki_sha256_hex"`
	SKI            string    `json:"ski,omitempty"`
	AKI            string    `json:"aki,omitempty"`
	Key            string    `json:"key"`
	Signature      string    `json:"signature"`
	IsCA           bool      `json:"is_ca"`
	MaxPathLen     int       `json:"max_path_len,omitempty"`
	MaxPathLenZero bool      `json:"max_path_len_zero,omitempty"`
	SelfSigned     bool      `json:"self_signed"`
}

type certNameConstraints struct {
	PermittedDNS    []string `json:"permitted_dns,omitempty"`
	ExcludedDNS     []string `json:"excluded_dns,omitempty"`
	PermittedIPs    []string `json:"permitted_ips,omitempty"`
	ExcludedIPs     []string `json:"excluded_ips,omitempty"`
	PermittedEmails []string `json:"permitted_emails,omitempty"`
	ExcludedEmails  []string `json:"excluded_emails,omitempty"`
}

type certInspection struct {
	Leaf               certSummary          `json:"leaf"`
	SANDNS             []string             `json:"san_dns,omitempty"`
	SANIPs             []string             `json:"san_ips,omitempty"`
	SANEmails          []string             `json:"san_emails,omitempty"`
	SANURIs            []string             `json:"san_uris,omitempty"`
	SANOtherNames      []string             `json:"san_other_names,omitempty"`
	KeyUsage           []string             `json:"key_usage,omitempty"`
	ExtKeyUsage        []string             `json:"ext_key_usage,omitempty"`
	UnknownExtKeyUsage []string             `json:"unknown_ext_key_usage,omitempty"`
	BasicConstraints   string               `json:"basic_constraints"`
	NameConstraints    *certNameConstraints `json:"name_constraints,omitempty"`
	CriticalExtensions []string             `json:"critical_extensions,omitempty"`
	CTSCTCount         int                  `json:"ct_sct_count,omitempty"`
	PQCReadiness       string               `json:"pqc_readiness"`
	CertPEM            string               `json:"cert_pem,omitempty"`
	ChainPEM           string               `json:"chain_pem,omitempty"`
	CRLURLs            []string             `json:"crl_urls,omitempty"`
	OCSPURLs           []string             `json:"ocsp_urls,omitempty"`
	AIAURLs            []string             `json:"aia_urls,omitempty"`
	Chain              []certSummary        `json:"chain"`
	Checks             []certCheck          `json:"checks"`

	leaf   *x509.Certificate
	issuer *x509.Certificate
}

type inspectInput struct {
	CertPEM, ChainPEM string
	TenantCAPEMs      []string // certificates of the tenant's CAs (complete the chain)
	UseSystemRoots    bool     // public/imported certificates: also check against the system pool
	KeyPEM            []byte   // nil = key not in the vault
	Internal          bool     // issued by the internal CA: CDP expected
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
	sum256 := sha256.Sum256(c.Raw)
	sum1 := sha1.Sum(c.Raw)
	spkiSum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	key, _ := keyDescription(c.PublicKey)
	return certSummary{
		Subject: c.Subject.String(), Issuer: c.Issuer.String(),
		NotBefore: c.NotBefore, NotAfter: c.NotAfter,
		Serial: strings.ToUpper(c.SerialNumber.Text(16)), SHA256: strings.ToUpper(hex.EncodeToString(sum256[:])),
		SHA1:           strings.ToUpper(hex.EncodeToString(sum1[:])),
		SPKISHA256B64:  base64.StdEncoding.EncodeToString(spkiSum[:]),
		SPKISHA256Hex:  strings.ToUpper(hex.EncodeToString(spkiSum[:])),
		SKI:            strings.ToUpper(hex.EncodeToString(c.SubjectKeyId)),
		AKI:            strings.ToUpper(hex.EncodeToString(c.AuthorityKeyId)),
		Key:            key,
		Signature:      c.SignatureAlgorithm.String(),
		IsCA:           c.IsCA,
		MaxPathLen:     c.MaxPathLen,
		MaxPathLenZero: c.MaxPathLenZero,
		SelfSigned:     c.CheckSignatureFrom(c) == nil && c.Subject.String() == c.Issuer.String(),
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

var unknownOIDLabels = map[string]string{
	"1.3.6.1.5.2.3.5":        "PKINIT KDC (1.3.6.1.5.2.3.5)",
	"1.3.6.1.4.1.311.20.2.2": "Smartcard Logon (1.3.6.1.4.1.311.20.2.2)",
	"1.3.6.1.4.1.311.20.2.1": "Certificate Request Agent (1.3.6.1.4.1.311.20.2.1)",
}

var extensionOIDNames = map[string]string{
	"2.5.29.15":               "Key Usage",
	"2.5.29.17":               "Subject Alternative Name",
	"2.5.29.19":               "Basic Constraints",
	"2.5.29.30":               "Name Constraints",
	"2.5.29.32":               "Certificate Policies",
	"2.5.29.37":               "Extended Key Usage",
	"1.3.6.1.5.5.7.1.1":       "Authority Information Access",
	"1.3.6.1.4.1.11129.2.4.2": "Signed Certificate Timestamp List",
}

func formatBasicConstraints(c *x509.Certificate) string {
	if !c.BasicConstraintsValid {
		return "none"
	}
	if !c.IsCA {
		return "CA:FALSE"
	}
	if c.MaxPathLen > 0 || c.MaxPathLenZero {
		return fmt.Sprintf("CA:TRUE, pathlen:%d", c.MaxPathLen)
	}
	return "CA:TRUE"
}

func extractSANOtherNames(c *x509.Certificate) []string {
	var out []string
	for _, ext := range c.Extensions {
		switch ext.Id.String() {
		case "2.5.29.17": // SubjectAltName SEQUENCE of GeneralName
			var seq asn1.RawValue
			if _, err := asn1.Unmarshal(ext.Value, &seq); err != nil {
				continue
			}
			rest := seq.Bytes
			for len(rest) > 0 {
				var gn asn1.RawValue
				var err error
				rest, err = asn1.Unmarshal(rest, &gn)
				if err != nil {
					break
				}
				if gn.Class == asn1.ClassContextSpecific && gn.Tag == 0 {
					var oid asn1.ObjectIdentifier
					valRest, oErr := asn1.Unmarshal(gn.Bytes, &oid)
					if oErr == nil && oid.String() == "1.3.6.1.4.1.311.20.2.3" {
						var wrap asn1.RawValue
						if _, wErr := asn1.Unmarshal(valRest, &wrap); wErr == nil {
							var upn string
							if _, uErr := asn1.Unmarshal(wrap.Bytes, &upn); uErr == nil && strings.TrimSpace(upn) != "" {
								out = append(out, "UPN: "+strings.TrimSpace(upn))
							}
						}
					} else if oErr == nil {
						out = append(out, "otherName: "+oid.String())
					}
				}
			}
		case "1.3.6.1.4.1.311.25.2": // Microsoft szOID_DS_CA_SECURITY_EXT
			var seq asn1.RawValue
			if _, err := asn1.Unmarshal(ext.Value, &seq); err == nil {
				var on asn1.RawValue
				if _, err := asn1.Unmarshal(seq.Bytes, &on); err == nil {
					var oid asn1.ObjectIdentifier
					valRest, oErr := asn1.Unmarshal(on.Bytes, &oid)
					if oErr == nil && oid.String() == "1.3.6.1.4.1.311.25.2.1" {
						var wrap asn1.RawValue
						if _, wErr := asn1.Unmarshal(valRest, &wrap); wErr == nil {
							var sidBytes []byte
							if _, sErr := asn1.Unmarshal(wrap.Bytes, &sidBytes); sErr == nil && len(sidBytes) > 0 {
								out = append(out, "AD-SID: "+string(sidBytes))
							}
						}
					}
				}
			}
		}
	}
	return out
}

func extractCTSCTCount(c *x509.Certificate) int {
	for _, ext := range c.Extensions {
		if ext.Id.String() != "1.3.6.1.4.1.11129.2.4.2" {
			continue
		}
		var listBytes []byte
		if _, err := asn1.Unmarshal(ext.Value, &listBytes); err != nil || len(listBytes) < 4 {
			continue
		}
		totalLen := int(binary.BigEndian.Uint16(listBytes[:2]))
		if 2+totalLen > len(listBytes) {
			totalLen = len(listBytes) - 2
		}
		off := 2
		count := 0
		for off+2 <= 2+totalLen {
			sctLen := int(binary.BigEndian.Uint16(listBytes[off : off+2]))
			off += 2
			if sctLen <= 0 || off+sctLen > 2+totalLen {
				break
			}
			count++
			off += sctLen
		}
		return count
	}
	return 0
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

// inspectCertificate reads details and chain and runs the offline checks.
func inspectCertificate(in inspectInput) (*certInspection, error) {
	certs := parsePEMCerts(in.CertPEM)
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificate in the PEM")
	}
	leaf := certs[0]
	res := &certInspection{
		Leaf:             summarize(leaf),
		SANDNS:           leaf.DNSNames,
		SANEmails:        leaf.EmailAddresses,
		SANOtherNames:    extractSANOtherNames(leaf),
		BasicConstraints: formatBasicConstraints(leaf),
		CTSCTCount:       extractCTSCTCount(leaf),
		CertPEM:          in.CertPEM,
		ChainPEM:         in.ChainPEM,
		CRLURLs:          leaf.CRLDistributionPoints,
		OCSPURLs:         leaf.OCSPServer,
		AIAURLs:          leaf.IssuingCertificateURL,
		Chain:            []certSummary{},
		Checks:           []certCheck{},
		leaf:             leaf,
	}
	for _, u := range leaf.URIs {
		if u != nil {
			res.SANURIs = append(res.SANURIs, u.String())
		}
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
	for _, oid := range leaf.UnknownExtKeyUsage {
		s := oid.String()
		if label, ok := unknownOIDLabels[s]; ok {
			s = label
		}
		res.UnknownExtKeyUsage = append(res.UnknownExtKeyUsage, s)
		res.ExtKeyUsage = append(res.ExtKeyUsage, s)
	}
	if len(leaf.PermittedDNSDomains) > 0 || len(leaf.ExcludedDNSDomains) > 0 ||
		len(leaf.PermittedIPRanges) > 0 || len(leaf.ExcludedIPRanges) > 0 ||
		len(leaf.PermittedEmailAddresses) > 0 || len(leaf.ExcludedEmailAddresses) > 0 {
		nc := &certNameConstraints{
			PermittedDNS:    leaf.PermittedDNSDomains,
			ExcludedDNS:     leaf.ExcludedDNSDomains,
			PermittedEmails: leaf.PermittedEmailAddresses,
			ExcludedEmails:  leaf.ExcludedEmailAddresses,
		}
		for _, ipn := range leaf.PermittedIPRanges {
			if ipn != nil {
				nc.PermittedIPs = append(nc.PermittedIPs, ipn.String())
			}
		}
		for _, ipn := range leaf.ExcludedIPRanges {
			if ipn != nil {
				nc.ExcludedIPs = append(nc.ExcludedIPs, ipn.String())
			}
		}
		res.NameConstraints = nc
	}
	for _, ext := range leaf.Extensions {
		if !ext.Critical {
			continue
		}
		oid := ext.Id.String()
		if friendly, ok := extensionOIDNames[oid]; ok {
			res.CriticalExtensions = append(res.CriticalExtensions, friendly+" ("+oid+")")
		} else {
			res.CriticalExtensions = append(res.CriticalExtensions, oid)
		}
	}
	add := func(id, status string, args map[string]string) {
		res.Checks = append(res.Checks, certCheck{ID: id, Status: status, Args: args})
	}

	// 1. Chain: intermediate CAs from chain_pem and the tenant CAs, roots = the self-signed ones among them (+ system pool).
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
	// Expiry is checked in step 2; the chain is verified at a point in time when the leaf is valid.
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
		verr = fmt.Errorf("no root CA known")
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

	// 2. Validity (proportional thresholds so 47d/6d certs are evaluated accurately).
	days := int(leaf.NotAfter.Sub(in.Now).Hours() / 24)
	warnDur, _ := monitor.ExpiryThresholds(leaf.NotBefore, leaf.NotAfter)
	warnDays := int(warnDur.Hours() / 24)
	switch {
	case in.Now.Before(leaf.NotBefore):
		add("not_yet_valid", "fail", map[string]string{"date": leaf.NotBefore.Format("2006-01-02")})
	case in.Now.After(leaf.NotAfter):
		add("validity", "fail", map[string]string{"date": leaf.NotAfter.Format("2006-01-02")})
	case days <= warnDays:
		add("validity", "warn", map[string]string{"days": strconv.Itoa(days)})
	default:
		add("validity", "ok", map[string]string{"days": strconv.Itoa(days)})
	}

	// 3. Key matches the certificate.
	if in.KeyPEM == nil {
		add("key_match", "info", nil)
	} else if signer, err := pki.ParsePrivateKeyPEM(in.KeyPEM); err != nil {
		add("key_match", "fail", nil)
	} else if eq, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool }); ok && eq.Equal(leaf.PublicKey) {
		add("key_match", "ok", nil)
	} else {
		add("key_match", "fail", nil)
	}

	// 4. Key strength and signature algorithm.
	key, bits := keyDescription(leaf.PublicKey)
	switch {
	case leaf.SignatureAlgorithm == x509.SHA1WithRSA || leaf.SignatureAlgorithm == x509.ECDSAWithSHA1 || leaf.SignatureAlgorithm == x509.MD5WithRSA:
		add("strength", "fail", map[string]string{"key": key, "sig": leaf.SignatureAlgorithm.String()})
		res.PQCReadiness = "weak"
	case strings.HasPrefix(key, "RSA") && bits < 2048:
		add("strength", "fail", map[string]string{"key": key, "sig": leaf.SignatureAlgorithm.String()})
		res.PQCReadiness = "weak"
	case strings.HasPrefix(key, "RSA") && bits < 3072:
		add("strength", "ok", map[string]string{"key": key, "sig": leaf.SignatureAlgorithm.String()})
		res.PQCReadiness = "classical_rsa2048"
	default:
		add("strength", "ok", map[string]string{"key": key, "sig": leaf.SignatureAlgorithm.String()})
		res.PQCReadiness = "classical_strong"
	}

	// 5. Revocation URLs: localhost is unreachable for clients; internal certificates need a CDP.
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

	// 6. Local revocation status.
	if in.Revoked {
		add("revoked", "fail", nil)
	} else {
		add("revoked", "ok", nil)
	}
	return res, nil
}

// checkCRLOnline fetches the first HTTP(S) CDP and looks for the serial number. Only with monitoring:probe (network access from the server's point of view).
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
		return certCheck{ID: "crl_online", Status: "warn", Args: map[string]string{"url": src, "error": err.Error()}}
	}
	if res.issuer != nil && crl.CheckSignatureFrom(res.issuer) != nil {
		return certCheck{ID: "crl_online", Status: "fail", Args: map[string]string{"url": src}}
	}
	for _, e := range crl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(res.leaf.SerialNumber) == 0 {
			return certCheck{ID: "crl_online", Status: "fail", Args: map[string]string{"url": src}}
		}
	}
	return certCheck{ID: "crl_online", Status: "ok", Args: map[string]string{"url": src, "next": crl.NextUpdate.Format("2006-01-02 15:04")}}
}

// checkOCSPOnline sends an RFC 6960 OCSP request to the first HTTP(S) AIA OCSP responder. Only with monitoring:probe.
func checkOCSPOnline(ctx context.Context, client *http.Client, res *certInspection) certCheck {
	var src string
	for _, u := range res.leaf.OCSPServer {
		if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
			src = u
			break
		}
	}
	if src == "" || res.issuer == nil {
		return certCheck{ID: "ocsp_online", Status: "info"}
	}
	ocspReqBytes, err := ocsp.CreateRequest(res.leaf, res.issuer, nil)
	if err != nil {
		return certCheck{ID: "ocsp_online", Status: "warn", Args: map[string]string{"url": src, "error": err.Error()}}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, src, bytes.NewReader(ocspReqBytes))
	if err != nil {
		return certCheck{ID: "ocsp_online", Status: "warn", Args: map[string]string{"url": src, "error": err.Error()}}
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	req.Header.Set("Accept", "application/ocsp-response")
	resp, err := client.Do(req)
	if err != nil {
		return certCheck{ID: "ocsp_online", Status: "warn", Args: map[string]string{"url": src, "error": err.Error()}}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return certCheck{ID: "ocsp_online", Status: "warn", Args: map[string]string{"url": src, "error": resp.Status}}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return certCheck{ID: "ocsp_online", Status: "warn", Args: map[string]string{"url": src, "error": err.Error()}}
	}
	parsed, err := ocsp.ParseResponseForCert(body, res.leaf, res.issuer)
	if err != nil {
		return certCheck{ID: "ocsp_online", Status: "warn", Args: map[string]string{"url": src, "error": err.Error()}}
	}
	switch parsed.Status {
	case ocsp.Good:
		return certCheck{ID: "ocsp_online", Status: "ok", Args: map[string]string{"url": src, "next": parsed.NextUpdate.Format("2006-01-02 15:04")}}
	case ocsp.Revoked:
		return certCheck{ID: "ocsp_online", Status: "fail", Args: map[string]string{"url": src}}
	default:
		return certCheck{ID: "ocsp_online", Status: "warn", Args: map[string]string{"url": src, "error": "unknown"}}
	}
}
