package netguard

import (
	"net"
	"net/http"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

// Options configures which resolved target IP ranges Control blocks after DNS resolution.
// Link-local (including cloud metadata 169.254.169.254 and fe80::/10), multicast,
// unspecified and broadcast addresses are always blocked.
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

// Control returns a net.Dialer.Control hook that validates the resolved destination IP
// (defeating DNS-rebinding and SSRF to loopback/metadata/private addresses).
func Control(opts Options) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return i18n.New("msg.monitor.probe_target_invalid")
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return i18n.New("msg.monitor.probe_ip_invalid")
		}
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
			ip.IsMulticast() || ip.IsUnspecified() || ip.Equal(net.IPv4bcast) {
			return i18n.New("msg.monitor.probe_target_forbidden", ip)
		}
		if (opts.BlockLoopback || opts.BlockPrivate) && ip.IsLoopback() && !allowLoopbackForTests.Load() {
			return i18n.New("msg.monitor.probe_target_forbidden", ip)
		}
		if opts.BlockPrivate && ip.IsPrivate() && !allowLoopbackForTests.Load() {
			return i18n.New("msg.monitor.probe_target_forbidden", ip)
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
