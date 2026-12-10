package netguard

import "testing"

func TestControlBlocksMetadataLoopbackAndPrivate(t *testing.T) {
	ctrlLoop := Control(Options{BlockLoopback: true})
	for _, bad := range []string{
		"169.254.169.254:80",
		"[fe80::1]:443",
		"[fd00:ec2::254]:80",
		"[64:ff9b::169.254.169.254]:80",
		"100.100.100.200:80",
		"0.1.2.3:443",
		"[2002:a9fe:a9fe::1]:80",
		"[2001::1]:80",
		"127.0.0.1:8443",
		"[::1]:443",
		"0.0.0.0:443",
		"224.0.0.1:443",
	} {
		if err := ctrlLoop("tcp", bad, nil); err == nil {
			t.Errorf("expected %s to be blocked with BlockLoopback=true", bad)
		}
	}
	for _, ok := range []string{"10.1.2.3:443", "192.168.1.10:443", "93.184.216.34:443"} {
		if err := ctrlLoop("tcp", ok, nil); err != nil {
			t.Errorf("expected %s to be allowed with BlockLoopback=true, got %v", ok, err)
		}
	}

	ctrlPriv := Control(Options{BlockLoopback: true, BlockPrivate: true})
	for _, bad := range []string{"10.1.2.3:443", "172.16.0.5:443", "192.168.1.10:443", "100.64.0.1:443", "[fc00::1]:443", "127.0.0.1:443"} {
		if err := ctrlPriv("tcp", bad, nil); err == nil {
			t.Errorf("expected %s to be blocked with BlockPrivate=true", bad)
		}
	}
	if err := ctrlPriv("tcp", "93.184.216.34:443", nil); err != nil {
		t.Errorf("expected public IP to pass BlockPrivate=true, got %v", err)
	}
}
