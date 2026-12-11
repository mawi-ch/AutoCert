package netguard

import (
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

// Proxy wraps http.ProxyFromEnvironment for transports that use Dialer: with a proxy the dialer only
// sees the proxy address, so the target host is resolved and checked against the same rules here.
// A target that does not resolve locally is left to the proxy (common with proxy-only DNS).
// shortcut: the proxy resolves the name again (DNS rebinding between both lookups is possible); upgrade to
// a CONNECT with a pinned IP if a proxy setup must be fully SSRF-proof.
func Proxy(opts Options) func(*http.Request) (*url.URL, error) {
	check := Control(opts)
	return func(req *http.Request) (*url.URL, error) {
		proxyURL, err := http.ProxyFromEnvironment(req)
		if err != nil || proxyURL == nil {
			return proxyURL, err
		}
		addrs, lookupErr := net.DefaultResolver.LookupNetIP(req.Context(), "ip", req.URL.Hostname())
		if lookupErr != nil {
			return proxyURL, nil
		}
		for _, a := range addrs {
			if err := check("tcp", net.JoinHostPort(a.String(), "0"), nil); err != nil {
				return nil, err
			}
		}
		return proxyURL, nil
	}
}

// NoRedirects refuses HTTP redirects so credentials or request bodies cannot be forwarded to another host.
func NoRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}
