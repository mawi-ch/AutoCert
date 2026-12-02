package monitor

import (
	"fmt"
	"net"
	"syscall"
)

// guardProbeDial wird als net.Dialer.Control erst NACH der DNS-Auflösung aufgerufen und sieht die tatsächliche
// Ziel-IP (schützt daher auch vor DNS-Rebinding). Der Probe darf interne Hosts prüfen (Kernaufgabe von AutoCert),
// aber nicht Adressen, die nie ein legitimes TLS-Ziel sind und missbraucht werden könnten – insbesondere die
// Cloud-Metadaten-Dienste unter 169.254.169.254 bzw. fe80::/10.
func guardProbeDial(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("ungültige Zieladresse")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("ungültige Ziel-IP")
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.Equal(net.IPv4bcast) {
		return fmt.Errorf("Zieladresse %s ist für Zertifikatsprüfungen nicht zulässig (Link-Local/Multicast/Unspecified)", ip)
	}
	return nil
}
