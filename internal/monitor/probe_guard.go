package monitor

import (
	"net"
	"syscall"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

// guardProbeDial is called as net.Dialer.Control only AFTER DNS resolution and sees the actual
// target IP (so it also protects against DNS rebinding). The probe may check internal hosts (AutoCert's core task),
// but not addresses that are never a legitimate TLS target and could be abused – in particular the
// cloud metadata services at 169.254.169.254 and fe80::/10.
func guardProbeDial(_, address string, _ syscall.RawConn) error {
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
	return nil
}
