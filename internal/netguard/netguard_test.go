package netguard

import (
	"net/http"
	"testing"
)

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

// Behind a proxy the dialer only sees the proxy, so Proxy must check the target itself.
func TestProxyChecksTargetBehindProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128") // read once per process by net/http
	p := Proxy(Options{BlockLoopback: true})
	bad, _ := http.NewRequest(http.MethodGet, "https://169.254.169.254/latest/meta-data", nil)
	if u, err := p(bad); err == nil {
		t.Fatalf("metadata address must be refused behind a proxy, got proxy %v", u)
	}
	ok, _ := http.NewRequest(http.MethodGet, "https://1.1.1.1/", nil)
	if u, err := p(ok); err != nil || u == nil || u.Host != "proxy.invalid:3128" {
		t.Fatalf("public target must use the proxy: %v %v", u, err)
	}
}
