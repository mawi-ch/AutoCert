package monitor

import (
	"syscall"

	"github.com/mawi-ch/AutoCert/internal/netguard"
)

// guardProbeDial delegates to netguard with BlockLoopback=false so TLS probes can check local and
// internal hosts while blocking link-local, cloud metadata, NAT64, and reserved addresses after DNS resolution.
func guardProbeDial(network, address string, c syscall.RawConn) error {
	return netguard.Control(netguard.Options{BlockLoopback: false})(network, address, c)
}
