package connectors

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/deploy"
	"github.com/mawi-ch/AutoCert/internal/netguard"
	"golang.org/x/crypto/ssh"
)

func startConnectorMockSSH(t *testing.T, handler func(cmd string, stdin []byte) ([]byte, uint32)) (host string, port int, keyPEM, fp string) {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	fp = ssh.FingerprintSHA256(hostSigner.PublicKey())

	clientPub, clientPriv, _ := ed25519.GenerateKey(rand.Reader)
	clientSSHPub, _ := ssh.NewPublicKey(clientPub)
	pemBlk, _ := ssh.MarshalPrivateKey(clientPriv, "")
	keyPEM = string(pem.EncodeToMemory(pemBlk))

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), clientSSHPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				_, chans, reqs, err := ssh.NewServerConn(raw, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for r := range chReqs {
							if r.Type != "exec" {
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
								continue
							}
							n := binary.BigEndian.Uint32(r.Payload[:4])
							cmd := string(r.Payload[4 : 4+n])
							_ = r.Reply(true, nil)
							stdin, _ := io.ReadAll(ch)
							out, code := handler(cmd, stdin)
							if len(out) > 0 {
								_, _ = ch.Write(out)
							}
							var st [4]byte
							binary.BigEndian.PutUint32(st[:], code)
							_, _ = ch.SendRequest("exit-status", false, st[:])
							return
						}
					}()
				}
			}(raw)
		}
	}()

	addrHost, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ = strconv.Atoi(portStr)
	return addrHost, port, keyPEM, fp
}

func TestSSHWebserverAndHAProxyValidateConfig(t *testing.T) {
	nginx := &SSHWebserverConnector{ServerKind: "ssh_nginx"}
	if err := nginx.ValidateConfig(json.RawMessage(`{"host":"web01.local","fullchain_path":"/etc/ssl/a.crt","privkey_path":"/etc/ssl/a.key"}`)); err != nil {
		t.Fatalf("expected valid nginx config: %v", err)
	}
	for _, bad := range []string{
		`{"host":"web01.local"}`,
		`{"host":"web01.local","fullchain_path":"/etc/ssl/a.crt","privkey_path":"/etc/ssl/a.key","reload_command":"sudo nginx -t && rm -rf /"}`,
		`{"host":"web01.local","fullchain_path":"/etc/ssl/a.crt;id","privkey_path":"/etc/ssl/a.key"}`,
	} {
		if err := nginx.ValidateConfig(json.RawMessage(bad)); err == nil {
			t.Errorf("expected error for invalid nginx config %s", bad)
		}
	}

	ha := &HAProxyConnector{}
	if err := ha.ValidateConfig(json.RawMessage(`{"host":"lb01.local","bundle_path":"/etc/haproxy/certs/web.pem"}`)); err != nil {
		t.Fatalf("expected valid haproxy config: %v", err)
	}
	if err := ha.ValidateConfig(json.RawMessage(`{"host":"lb01.local","bundle_path":"/etc/haproxy/certs/web.pem","test_command":"cat /etc/shadow"}`)); err == nil {
		t.Fatal("expected injected haproxy test_command to be rejected")
	}
}

func TestSSHWebserverAndHAProxyDeployNative(t *testing.T) {
	netguard.AllowLoopbackForTesting(t)

	var mu sync.Mutex
	var seen []struct{ cmd, stdin string }
	var exitCode uint32
	host, port, keyPEM, fp := startConnectorMockSSH(t, func(cmd string, stdin []byte) ([]byte, uint32) {
		mu.Lock()
		seen = append(seen, struct{ cmd, stdin string }{cmd: cmd, stdin: string(stdin)})
		code := exitCode
		mu.Unlock()
		if code != 0 {
			return []byte("simulated failure"), code
		}
		return []byte("reloaded"), 0
	})

	bundle := deploy.CertBundle{
		FullChainPEM:  "FULLCHAIN-PEM",
		PrivateKeyPEM: "PRIVKEY-PEM",
	}
	creds, _ := json.Marshal(map[string]string{"private_key_pem": keyPEM})

	nginx := &SSHWebserverConnector{ServerKind: "ssh_nginx"}
	ngCfg, _ := json.Marshal(map[string]any{
		"host":                 host,
		"port":                 port,
		"user":                 "autocert",
		"fullchain_path":       "/etc/nginx/ssl/site.pem",
		"privkey_path":         "/etc/nginx/ssl/site.key",
		"host_key_fingerprint": fp,
	})
	if res, err := nginx.Deploy(context.Background(), bundle, ngCfg, creds); err != nil || res.ObjectName != "/etc/nginx/ssl/site.pem" {
		t.Fatalf("nginx Deploy failed: res=%+v err=%v", res, err)
	}

	ha := &HAProxyConnector{}
	haCfg, _ := json.Marshal(map[string]any{
		"host":                 host,
		"port":                 port,
		"user":                 "autocert",
		"bundle_path":          "/etc/haproxy/ssl/bundle.pem",
		"host_key_fingerprint": fp,
	})
	if res, err := ha.Deploy(context.Background(), bundle, haCfg, creds); err != nil || res.ObjectName != "/etc/haproxy/ssl/bundle.pem" {
		t.Fatalf("haproxy Deploy failed: res=%+v err=%v", res, err)
	}

	mu.Lock()
	if len(seen) != 2 {
		t.Fatalf("expected 2 SSH calls, got %d", len(seen))
	}
	if seen[0].cmd != "sh -s" || !strings.Contains(seen[0].stdin, "sudo nginx -t") || !strings.Contains(seen[0].stdin, "/etc/nginx/ssl/site.pem") {
		t.Fatalf("unexpected nginx script: cmd=%q stdin=%q", seen[0].cmd, seen[0].stdin)
	}
	if seen[1].cmd != "sh -s" || !strings.Contains(seen[1].stdin, "haproxy -c") || !strings.Contains(seen[1].stdin, "/etc/haproxy/ssl/bundle.pem") {
		t.Fatalf("unexpected haproxy command: cmd=%q stdin=%q", seen[1].cmd, seen[1].stdin)
	}
	exitCode = 42
	mu.Unlock()

	if _, err := nginx.Deploy(context.Background(), bundle, ngCfg, creds); err == nil {
		t.Fatal("expected non-zero SSH exit to return rollback error")
	}
}
