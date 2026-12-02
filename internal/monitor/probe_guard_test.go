package monitor

import "testing"

func TestGuardProbeDialBlocksMetadataAndSpecialRanges(t *testing.T) {
	for _, bad := range []string{"169.254.169.254:80", "[fe80::1]:443", "0.0.0.0:443", "224.0.0.1:443", "255.255.255.255:443", "[::]:443", "169.254.0.5:443"} {
		if err := guardProbeDial("tcp", bad, nil); err == nil {
			t.Errorf("%s muss blockiert werden", bad)
		}
	}
	for _, ok := range []string{"10.1.2.3:443", "192.168.1.10:636", "127.0.0.1:8443", "93.184.216.34:443", "[2001:db8::1]:443"} {
		if err := guardProbeDial("tcp", ok, nil); err != nil {
			t.Errorf("%s muss erlaubt bleiben: %v", ok, err)
		}
	}
}
