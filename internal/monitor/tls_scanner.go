package monitor

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

// ProbeResult enthält das detaillierte Live-Validierungsergebnis eines TLS-/STARTTLS-Endpunkts.
type ProbeResult struct {
	SubjectCN          string    `json:"subject_cn"`
	IssuerCN           string    `json:"issuer_cn"`
	ObservedThumbprint string    `json:"observed_thumbprint"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	DaysRemaining      int       `json:"days_remaining"`
	ChainLength        int       `json:"chain_length"`
	ThumbprintMatches  bool      `json:"thumbprint_matches"`
	HealthState        string    `json:"health_state"` // healthy, warning, critical, unreachable
}

// ProbeEndpoint prüft aktiv das live ausgelieferte X.509-Zertifikat auf HTTPS, LDAPS (636),
// SMTPS (465), SMTP+STARTTLS (25/587), IMAPS (993), IMAP+STARTTLS (143) und RDP-TLS (3389).
func ProbeEndpoint(ctx context.Context, host string, port int, protocol, sni, expectedThumbprintSHA256 string) (*ProbeResult, error) {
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
		InsecureSkipVerify: true, // Wir werten das reale Serverzertifikat & dessen Restlaufzeit selbst aus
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
		r := bufio.NewReader(rawConn)
		_, _ = r.ReadString('\n') // 220 Banner
		_, _ = fmt.Fprintf(rawConn, "EHLO autocert-monitor.local\r\n")
		for {
			line, lErr := r.ReadString('\n')
			if lErr != nil || len(line) < 4 || line[3] == ' ' {
				break
			}
		}
		_, _ = fmt.Fprintf(rawConn, "STARTTLS\r\n")
		resp, _ := r.ReadString('\n')
		if !strings.HasPrefix(resp, "220") {
			return &ProbeResult{HealthState: "unreachable"}, errors.New("server lehnte SMTP STARTTLS ab: " + strings.TrimSpace(resp))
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
		r := bufio.NewReader(rawConn)
		_, _ = r.ReadString('\n')
		_, _ = fmt.Fprintf(rawConn, "a001 STARTTLS\r\n")
		resp, _ := r.ReadString('\n')
		if !strings.Contains(resp, "OK") {
			return &ProbeResult{HealthState: "unreachable"}, errors.New("server lehnte IMAP STARTTLS ab")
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
		return &ProbeResult{HealthState: "critical"}, errors.New("kein Server-Zertifikat im TLS-Handshake erhalten")
	}

	leaf := state.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	observedThumb := strings.ToUpper(hex.EncodeToString(sum[:]))
	daysLeft := int(math.Floor(time.Until(leaf.NotAfter).Hours() / 24.0))

	matches := true
	if expectedThumbprintSHA256 != "" {
		matches = strings.EqualFold(observedThumb, strings.TrimSpace(expectedThumbprintSHA256))
	}

	health := "healthy"
	if !matches || daysLeft <= 7 {
		health = "critical"
	} else if daysLeft <= 21 {
		health = "warning"
	}

	return &ProbeResult{
		SubjectCN:          leaf.Subject.CommonName,
		IssuerCN:           leaf.Issuer.CommonName,
		ObservedThumbprint: observedThumb,
		NotBefore:          leaf.NotBefore,
		NotAfter:           leaf.NotAfter,
		DaysRemaining:      daysLeft,
		ChainLength:        len(state.PeerCertificates),
		ThumbprintMatches:  matches,
		HealthState:        health,
	}, nil
}
