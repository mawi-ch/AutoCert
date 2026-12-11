package monitor

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// ProbeResult contains the detailed live validation result of a TLS/STARTTLS endpoint.
type ProbeResult struct {
	SubjectCN          string    `json:"subject_cn"`
	IssuerCN           string    `json:"issuer_cn"`
	ObservedThumbprint string    `json:"observed_thumbprint"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	DaysRemaining      int       `json:"days_remaining"`
	ChainLength        int       `json:"chain_length"`
	ChainValid         bool      `json:"chain_valid"`
	HostnameValid      bool      `json:"hostname_valid"`
	TLSVersion         string    `json:"tls_version,omitempty"`
	CipherSuite        string    `json:"cipher_suite,omitempty"`
	KeyExchange        string    `json:"key_exchange,omitempty"`
	VerifyError        string    `json:"verify_error,omitempty"`
	ThumbprintMatches  bool      `json:"thumbprint_matches"`
	HealthState        string    `json:"health_state"` // healthy, warning, critical, unreachable
}

// TenantRootPool builds a root CertPool combining the host system roots and any active/locked internal CAs.
func TenantRootPool(cas []*store.CertificateAuthority) *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	} else {
		pool = pool.Clone()
	}
	for _, ca := range cas {
		if ca == nil || ca.Status == "revoked" {
			continue
		}
		if ca.CertPEM != "" {
			pool.AppendCertsFromPEM([]byte(ca.CertPEM))
		}
		if ca.ChainPEM != "" {
			pool.AppendCertsFromPEM([]byte(ca.ChainPEM))
		}
	}
	return pool
}

// ExpiryThresholds returns proportional warning/critical remaining-lifetime durations:
// warning <= min(21d, lifetime/3) and critical <= min(7d, lifetime/6), so 47-day and 6-day certs do not false-alert.
func ExpiryThresholds(notBefore, notAfter time.Time) (warnDur, critDur time.Duration) {
	warnDur = 21 * 24 * time.Hour
	critDur = 7 * 24 * time.Hour
	if life := notAfter.Sub(notBefore); life > 0 {
		if third := life / 3; third < warnDur {
			warnDur = third
		}
		if sixth := life / 6; sixth < critDur {
			critDur = sixth
		}
	}
	return warnDur, critDur
}

// ProbeEndpoint actively checks the X.509 certificate served live on HTTPS, LDAPS (636),
// SMTPS (465), SMTP+STARTTLS (25/587), IMAPS (993), IMAP+STARTTLS (143) and RDP TLS (3389).
func ProbeEndpoint(ctx context.Context, host string, port int, protocol, sni, expectedThumbprintSHA256 string) (*ProbeResult, error) {
	return ProbeEndpointWithRoots(ctx, host, port, protocol, sni, expectedThumbprintSHA256, nil)
}

// ProbeEndpointWithRoots performs a live TLS probe and verifies chain + hostname against the provided root pool (or system roots when nil).
func ProbeEndpointWithRoots(ctx context.Context, host string, port int, protocol, sni, expectedThumbprintSHA256 string, roots *x509.CertPool) (*ProbeResult, error) {
	if sni == "" {
		sni = host
	}
	if port < 1 || port > 65535 {
		return &ProbeResult{HealthState: "unreachable"}, i18n.New("msg.monitor.probe_port_invalid", port)
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: 8 * time.Second, Control: guardProbeDial}
	if dl, ok := ctx.Deadline(); ok {
		dialer.Deadline = dl
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         sni,
		InsecureSkipVerify: true, // We evaluate the real server certificate & its remaining lifetime ourselves
	}

	var tlsConn *tls.Conn
	switch strings.ToLower(protocol) {
	case "smtp_starttls":
		rawConn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return &ProbeResult{HealthState: "unreachable"}, err
		}
		defer rawConn.Close()
		_ = rawConn.SetDeadline(time.Now().Add(8 * time.Second))
		r := bufio.NewReaderSize(io.LimitReader(rawConn, 64*1024), 4096)
		_, _ = r.ReadString('\n') // 220 Banner
		_, _ = fmt.Fprintf(rawConn, "EHLO autocert-monitor.local\r\n")
		for i := 0; i < 64; i++ {
			line, lErr := r.ReadString('\n')
			if lErr != nil || len(line) < 4 || line[3] == ' ' {
				break
			}
		}
		_, _ = fmt.Fprintf(rawConn, "STARTTLS\r\n")
		resp, _ := r.ReadString('\n')
		if !strings.HasPrefix(resp, "220") {
			return &ProbeResult{HealthState: "unreachable"}, errors.New("server rejected SMTP STARTTLS: " + strings.TrimSpace(resp))
		}
		tlsConn = tls.Client(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return &ProbeResult{HealthState: "unreachable"}, err
		}

	case "imap_starttls":
		rawConn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return &ProbeResult{HealthState: "unreachable"}, err
		}
		defer rawConn.Close()
		_ = rawConn.SetDeadline(time.Now().Add(8 * time.Second))
		r := bufio.NewReaderSize(io.LimitReader(rawConn, 64*1024), 4096)
		_, _ = r.ReadString('\n')
		_, _ = fmt.Fprintf(rawConn, "a001 STARTTLS\r\n")
		resp, _ := r.ReadString('\n')
		if !strings.Contains(resp, "OK") {
			return &ProbeResult{HealthState: "unreachable"}, errors.New("server rejected IMAP STARTTLS")
		}
		tlsConn = tls.Client(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return &ProbeResult{HealthState: "unreachable"}, err
		}

	default: // https, ldaps (636), smtps (465), imaps (993), rdp_tls (3389)
		rawConn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return &ProbeResult{HealthState: "unreachable"}, err
		}
		defer rawConn.Close()
		_ = rawConn.SetDeadline(time.Now().Add(8 * time.Second))
		tlsConn = tls.Client(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return &ProbeResult{HealthState: "unreachable"}, err
		}
	}

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return &ProbeResult{HealthState: "critical"}, errors.New("no server certificate received in the TLS handshake")
	}

	leaf := state.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	observedThumb := strings.ToUpper(hex.EncodeToString(sum[:]))
	daysLeft := int(math.Floor(time.Until(leaf.NotAfter).Hours() / 24.0))

	if roots == nil {
		if sys, sErr := x509.SystemCertPool(); sErr == nil && sys != nil {
			roots = sys
		} else {
			roots = x509.NewCertPool()
		}
	}
	inters := x509.NewCertPool()
	for _, ic := range state.PeerCertificates[1:] {
		inters.AddCert(ic)
	}
	_, chainErr := leaf.Verify(x509.VerifyOptions{
		Intermediates: inters,
		Roots:         roots,
		CurrentTime:   time.Now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	chainValid := chainErr == nil
	hostErr := leaf.VerifyHostname(sni)
	hostnameValid := hostErr == nil

	var verifyErr string
	if hostErr != nil {
		verifyErr = hostErr.Error()
	} else if chainErr != nil {
		verifyErr = chainErr.Error()
	}

	matches := true
	if expectedThumbprintSHA256 != "" {
		matches = strings.EqualFold(observedThumb, strings.TrimSpace(expectedThumbprintSHA256))
	}

	warnDur, critDur := ExpiryThresholds(leaf.NotBefore, leaf.NotAfter)
	rem := time.Until(leaf.NotAfter)
	health := "healthy"
	if !matches || rem <= critDur || !hostnameValid {
		health = "critical"
	} else if !chainValid || rem <= warnDur {
		health = "warning"
	}

	var kex string
	if state.CurveID != 0 {
		kex = state.CurveID.String()
	}

	return &ProbeResult{
		SubjectCN:          leaf.Subject.CommonName,
		IssuerCN:           leaf.Issuer.CommonName,
		ObservedThumbprint: observedThumb,
		NotBefore:          leaf.NotBefore,
		NotAfter:           leaf.NotAfter,
		DaysRemaining:      daysLeft,
		ChainLength:        len(state.PeerCertificates),
		ChainValid:         chainValid,
		HostnameValid:      hostnameValid,
		TLSVersion:         tls.VersionName(state.Version),
		CipherSuite:        tls.CipherSuiteName(state.CipherSuite),
		KeyExchange:        kex,
		VerifyError:        verifyErr,
		ThumbprintMatches:  matches,
		HealthState:        health,
	}, nil
}
