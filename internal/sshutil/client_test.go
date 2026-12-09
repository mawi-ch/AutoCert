package sshutil

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/netguard"
	"golang.org/x/crypto/ssh"
)

type capturedExec struct {
	cmd   string
	stdin []byte
}

func startMockSSHServer(t *testing.T, handler func(cmd string, stdin []byte) ([]byte, uint32)) (addr string, clientKeyPEM string, hostFingerprint string) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	hostFingerprint = ssh.FingerprintSHA256(hostSigner.PublicKey())

	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientSSHPub, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		t.Fatal(err)
	}
	pemBlk, err := ssh.MarshalPrivateKey(clientPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	clientKeyPEM = string(pem.EncodeToMemory(pemBlk))

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), clientSSHPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized key")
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
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveMockSSHConn(conn, cfg, handler)
		}
	}()
	return ln.Addr().String(), clientKeyPEM, hostFingerprint
}

func serveMockSSHConn(raw net.Conn, cfg *ssh.ServerConfig, handler func(cmd string, stdin []byte) ([]byte, uint32)) {
	defer raw.Close()
	_, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}
		ch, chReqs, err := newChan.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer ch.Close()
			for req := range chReqs {
				if req.Type != "exec" {
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
					continue
				}
				if len(req.Payload) < 4 {
					_ = req.Reply(false, nil)
					return
				}
				cmdLen := binary.BigEndian.Uint32(req.Payload[:4])
				cmd := string(req.Payload[4 : 4+cmdLen])
				_ = req.Reply(true, nil)
				stdin, _ := io.ReadAll(ch)
				out, code := handler(cmd, stdin)
				if len(out) > 0 {
					_, _ = ch.Write(out)
				}
				var status [4]byte
				binary.BigEndian.PutUint32(status[:], code)
				_, _ = ch.SendRequest("exit-status", false, status[:])
				return
			}
		}()
	}
}

func TestNativeSSHRunAndUploadFileAndHostKeyPinning(t *testing.T) {
	netguard.AllowLoopbackForTesting(t)

	var mu sync.Mutex
	var calls []capturedExec
	addr, keyPEM, fp := startMockSSHServer(t, func(cmd string, stdin []byte) ([]byte, uint32) {
		mu.Lock()
		calls = append(calls, capturedExec{cmd: cmd, stdin: append([]byte(nil), stdin...)})
		mu.Unlock()
		return []byte("OK:" + cmd), 0
	})
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)

	out, err := Run(context.Background(), ClientConfig{
		User:               "deploy",
		Host:               host,
		Port:               port,
		PrivateKeyPEM:      keyPEM,
		HostKeyFingerprint: fp,
	}, "nginx -t", []byte("input-data"))
	if err != nil {
		t.Fatalf("Run with valid fingerprint failed: %v (%s)", err, string(out))
	}
	if string(out) != "OK:nginx -t" {
		t.Fatalf("unexpected output: %q", string(out))
	}

	// Wrong host key fingerprint must fail
	if _, err := Run(context.Background(), ClientConfig{
		User:               "deploy",
		Host:               host,
		Port:               port,
		PrivateKeyPEM:      keyPEM,
		HostKeyFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}, "nginx -t", nil); err == nil {
		t.Fatal("expected mismatched host key fingerprint to fail")
	}

	// UploadFile must stream bytes over stdin without scp binary
	payload := []byte("DER-BYTES-123")
	if err := UploadFile(context.Background(), ClientConfig{
		User:               "deploy",
		Host:               host,
		Port:               port,
		PrivateKeyPEM:      keyPEM,
		HostKeyFingerprint: strings.TrimPrefix(fp, "SHA256:"),
	}, "/var/www/crl/sub.crl", payload, 0o644); err != nil {
		t.Fatalf("UploadFile failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 2 {
		t.Fatalf("expected 2 server calls, got %d", len(calls))
	}
	if string(calls[0].stdin) != "input-data" {
		t.Fatalf("expected stdin on Run, got %q", string(calls[0].stdin))
	}
	if !strings.Contains(calls[1].cmd, "/var/www/crl/sub.crl") || !bytes.Equal(calls[1].stdin, payload) {
		t.Fatalf("unexpected UploadFile exec=%q stdin=%q", calls[1].cmd, string(calls[1].stdin))
	}
}
