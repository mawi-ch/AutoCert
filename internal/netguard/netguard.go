package netguard

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

// Options configures which resolved target IP ranges Control blocks after DNS resolution.
// Link-local (including cloud metadata 169.254.169.254, fd00:ec2::254 and fe80::/10), multicast,
// NAT64, IPv4-translation, 0.0.0.0/8, unspecified and broadcast addresses are always blocked.
type Options struct {
	BlockLoopback bool
	BlockPrivate  bool
}

var allowLoopbackForTests atomic.Bool

// AllowLoopbackForTesting temporarily permits loopback connections inside unit tests
// that spin up httptest servers on 127.0.0.1 / ::1.
func AllowLoopbackForTesting(t interface{ Cleanup(func()) }) {
	prev := allowLoopbackForTests.Swap(true)
	t.Cleanup(func() {
		allowLoopbackForTests.Store(prev)
	})
}

var alwaysBlockedPrefixes = mustParsePrefixes(
	"0.0.0.0/8",          // RFC 1122 "this network" (routes to loopback on Linux/macOS)
	"169.254.0.0/16",     // IPv4 link-local & cloud metadata
	"100.100.100.200/32", // Alibaba Cloud metadata
	"240.0.0.0/4",        // Reserved / broadcast
	"fe80::/10",          // IPv6 link-local
	"fd00:ec2::254/128",  // AWS IMDSv2 IPv6
	"64:ff9b::/96",       // NAT64 well-known prefix
	"64:ff9b:1::/48",     // NAT64 local-use prefix
	"2002::/16",          // 6to4 IPv4-embedded prefix
	"2001::/32",          // Teredo prefix
	"::ffff:0:0:0/96",    // IPv4-translated prefix
)

var privateBlockedPrefixes = mustParsePrefixes(
	"10.0.0.0/8",     // RFC 1918
	"172.16.0.0/12",  // RFC 1918
	"192.168.0.0/16", // RFC 1918
	"100.64.0.0/10",  // CGNAT / shared address space (RFC 6598)
	"198.18.0.0/15",  // Benchmarking (RFC 2544)
	"fc00::/7",       // IPv6 ULA
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

func prefixContains(list []netip.Prefix, addr netip.Addr) bool {
	for _, p := range list {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// isIPv4CompatibleNonLoopback catches deprecated ::/96 IPv4-compatible IPv6 addresses (excluding ::1 and ::).
func isIPv4CompatibleNonLoopback(addr netip.Addr) bool {
	if !addr.Is6() {
		return false
	}
	b := addr.As16()
	for i := 0; i < 12; i++ {
		if b[i] != 0 {
			return false
		}
	}
	return !addr.IsLoopback()
}

// Control returns a net.Dialer.Control hook that validates the resolved destination IP
// (defeating DNS-rebinding and SSRF to loopback/metadata/private addresses).
func Control(opts Options) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return i18n.New("msg.monitor.probe_target_invalid")
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return i18n.New("msg.monitor.probe_ip_invalid")
		}
		addr = addr.Unmap().WithZone("")
		if addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
			addr.IsInterfaceLocalMulticast() || addr.IsMulticast() ||
			prefixContains(alwaysBlockedPrefixes, addr) || isIPv4CompatibleNonLoopback(addr) {
			return i18n.New("msg.monitor.probe_target_forbidden", addr.String())
		}
		if (opts.BlockLoopback || opts.BlockPrivate) && addr.IsLoopback() && !allowLoopbackForTests.Load() {
			return i18n.New("msg.monitor.probe_target_forbidden", addr.String())
		}
		if opts.BlockPrivate && (addr.IsPrivate() || prefixContains(privateBlockedPrefixes, addr)) && !allowLoopbackForTests.Load() {
			return i18n.New("msg.monitor.probe_target_forbidden", addr.String())
		}
		return nil
	}
}

// Dialer builds a *net.Dialer with the given timeout and SSRF Control guard.
func Dialer(timeout time.Duration, opts Options) *net.Dialer {
	return &net.Dialer{
		Timeout:   timeout,
		Control:   Control(opts),
		KeepAlive: 30 * time.Second,
	}
}

// NoRedirects refuses HTTP redirects so credentials or request bodies cannot be forwarded to another host.
func NoRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// proxyFromEnvironment is replaceable in tests (net/http reads the environment only once per process).
var proxyFromEnvironment = http.ProxyFromEnvironment

// DialContext is the guarded dial function for HTTP transports (leave Transport.Proxy unset). Without a proxy it dials
// like Dialer. With HTTP(S)_PROXY it resolves and checks the target itself and opens the CONNECT tunnel to the checked
// IP, so the proxy cannot resolve the name to another address (DNS rebinding); TLS still verifies the host name.
// A target that does not resolve locally is left to the proxy by name (proxy-only DNS).
func DialContext(timeout time.Duration, opts Options) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := Dialer(timeout, opts)
	check := Control(opts)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		scheme := "https" // the dialer does not see the URL: port 80 is taken as http, anything else as https
		if port == "80" {
			scheme = "http"
		}
		proxyURL, err := proxyFromEnvironment(&http.Request{URL: &url.URL{Scheme: scheme, Host: addr}})
		if err != nil || proxyURL == nil {
			if err != nil {
				return nil, err
			}
			return d.DialContext(ctx, network, addr)
		}
		target := addr
		if ips, lookupErr := net.DefaultResolver.LookupNetIP(ctx, "ip", host); lookupErr == nil && len(ips) > 0 {
			for _, ip := range ips {
				if err := check("tcp", net.JoinHostPort(ip.String(), port), nil); err != nil {
					return nil, err
				}
			}
			target = net.JoinHostPort(ips[0].Unmap().String(), port)
		}
		return connectTunnel(ctx, d, proxyURL, target)
	}
}

// connectTunnel opens an HTTP CONNECT tunnel (RFC 9110 §9.3.6) to target through the proxy.
func connectTunnel(ctx context.Context, d *net.Dialer, proxyURL *url.URL, target string) (net.Conn, error) {
	proxyAddr := proxyURL.Host
	if proxyURL.Port() == "" {
		port := "80"
		if proxyURL.Scheme == "https" {
			port = "443"
		}
		proxyAddr = net.JoinHostPort(proxyURL.Hostname(), port)
	}
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if proxyURL.Scheme == "https" {
		tc := tls.Client(conn, &tls.Config{ServerName: proxyURL.Hostname(), MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tc
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: target}, Host: target, Header: http.Header{}}
	if u := proxyURL.User; u != nil {
		pw, _ := u.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+pw)))
	}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || br.Buffered() > 0 {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy CONNECT %s: %s", target, resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
