package acmeserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/netguard"
)

// RFC 8737 §6.1 (acme-tls/1 ALPN protocol) and §6.2 (id-pe-acmeIdentifier).
const acmeTLSALPNProto = "acme-tls/1"

var oidACMEIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}

var tlsALPNDialer = netguard.Dialer(5*time.Second, netguard.Options{BlockLoopback: true})

// probeTLSALPN01 connects to domain:443 with SNI domain and only the acme-tls/1 protocol (RFC 8737 §3) and
// returns the presented certificate. It is self-signed by design, so the chain is not verified.
func probeTLSALPN01(ctx context.Context, domain string) (*x509.Certificate, error) {
	if !validACMEDNSIdentifier(domain) || strings.HasPrefix(domain, "*.") {
		return nil, errors.New("tls-alpn-01: invalid domain identifier")
	}
	raw, err := tlsALPNDialer.DialContext(ctx, "tcp", net.JoinHostPort(domain, "443"))
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	conn := tls.Client(raw, &tls.Config{
		ServerName:         domain,
		NextProtos:         []string{acmeTLSALPNProto},
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // RFC 8737 §3: the validation certificate is self-signed; its content is checked below
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := conn.ConnectionState()
	if st.NegotiatedProtocol != acmeTLSALPNProto {
		return nil, fmt.Errorf("tls-alpn-01: server did not negotiate %s", acmeTLSALPNProto)
	}
	if len(st.PeerCertificates) == 0 {
		return nil, errors.New("tls-alpn-01: no certificate presented")
	}
	return st.PeerCertificates[0], nil
}

// checkTLSALPN01Cert applies RFC 8737 §3: exactly one subjectAltName, the dNSName being validated, and a critical
// acmeIdentifier extension holding the SHA-256 digest of the key authorization as an OCTET STRING.
func checkTLSALPN01Cert(cert *x509.Certificate, domain, keyAuth string) error {
	if len(cert.DNSNames) != 1 || !strings.EqualFold(cert.DNSNames[0], domain) ||
		len(cert.IPAddresses) > 0 || len(cert.EmailAddresses) > 0 || len(cert.URIs) > 0 {
		return errors.New("tls-alpn-01: certificate must name exactly the validated domain")
	}
	want := sha256.Sum256([]byte(keyAuth))
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidACMEIdentifier) {
			continue
		}
		var got []byte
		if rest, err := asn1.Unmarshal(ext.Value, &got); err != nil || len(rest) != 0 {
			return errors.New("tls-alpn-01: malformed acmeIdentifier extension")
		}
		if !ext.Critical {
			return errors.New("tls-alpn-01: acmeIdentifier extension must be critical")
		}
		if !bytes.Equal(got, want[:]) {
			return errors.New("tls-alpn-01: key authorization does not match")
		}
		return nil
	}
	return errors.New("tls-alpn-01: acmeIdentifier extension missing")
}
