package netguard

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"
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

// Behind a proxy the target is checked here and the CONNECT tunnel names the checked IP (no second lookup by the proxy).
func TestDialContextPinsTargetBehindProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type seen struct{ line, auth string }
	got := make(chan seen, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				got <- seen{req.Method + " " + req.Host, req.Header.Get("Proxy-Authorization")}
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
				_, _ = io.Copy(c, br) // echo
			}(c)
		}
	}()
	proxy := &url.URL{Scheme: "http", Host: ln.Addr().String(), User: url.UserPassword("u", "p")}
	prev := proxyFromEnvironment
	proxyFromEnvironment = func(*http.Request) (*url.URL, error) { return proxy, nil }
	t.Cleanup(func() { proxyFromEnvironment = prev })
	dial := DialContext(5*time.Second, Options{})

	if _, err := dial(context.Background(), "tcp", "169.254.169.254:443"); err == nil {
		t.Fatal("metadata address must be refused before reaching the proxy")
	}
	conn, err := dial(context.Background(), "tcp", "localhost:443")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("pong"))
	buf := make([]byte, 4)
	_, _ = io.ReadFull(conn, buf)
	_ = conn.Close()
	s := <-got
	if (s.line != "CONNECT 127.0.0.1:443" && s.line != "CONNECT [::1]:443") || s.auth != "Basic dTpw" || string(buf) != "pong" {
		t.Fatalf("tunnel: %+v %q", s, buf)
	}
	if conn, err := dial(context.Background(), "tcp", "name.invalid:443"); err == nil {
		_ = conn.Close()
		if s := <-got; s.line != "CONNECT name.invalid:443" {
			t.Fatalf("unresolvable name must go to the proxy by name, got %q", s.line)
		}
	}
}
