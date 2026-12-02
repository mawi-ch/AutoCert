package monitor

import (
	"net"
	"syscall"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

// guardProbeDial wird als net.Dialer.Control erst NACH der DNS-Auflösung aufgerufen und sieht die tatsächliche
// Ziel-IP (schützt daher auch vor DNS-Rebinding). Der Probe darf interne Hosts prüfen (Kernaufgabe von AutoCert),
// aber nicht Adressen, die nie ein legitimes TLS-Ziel sind und missbraucht werden könnten – insbesondere die
// Cloud-Metadaten-Dienste unter 169.254.169.254 bzw. fe80::/10.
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
