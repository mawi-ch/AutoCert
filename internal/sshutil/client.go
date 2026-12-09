package sshutil

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/netguard"
	"golang.org/x/crypto/ssh"
)

// ClientConfig configures a native Go SSH connection using public-key authentication.
// HostKeyFingerprint optionally pins the remote server's SHA-256 host key ("SHA256:..." or raw base64).
type ClientConfig struct {
	User               string
	Host               string
	Port               int
	PrivateKeyPEM      string
	HostKeyFingerprint string
}

// Run opens a native SSH connection over netguard, authenticates with the private key,
// runs cmd (optionally feeding stdin), and returns combined stdout/stderr output.
func Run(ctx context.Context, cfg ClientConfig, cmd string, stdin []byte) ([]byte, error) {
	if cfg.Port <= 0 {
		cfg.Port = 22
	}
	if strings.TrimSpace(cfg.User) == "" {
		cfg.User = "autocert"
	}
	if err := ValidateTarget(cfg.User, cfg.Host, cfg.Port); err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.PrivateKeyPEM) == "" {
		return nil, errors.New("SSH private key is missing")
	}
	signer, err := ssh.ParsePrivateKey([]byte(cfg.PrivateKeyPEM))
	if err != nil {
		return nil, fmt.Errorf("invalid SSH private key: %w", err)
	}

	hostKeyCB := ssh.InsecureIgnoreHostKey()
	if fp := normalizeFingerprint(cfg.HostKeyFingerprint); fp != "" {
		hostKeyCB = func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got := normalizeFingerprint(ssh.FingerprintSHA256(key))
			if subtle.ConstantTimeCompare([]byte(got), []byte(fp)) != 1 {
				return fmt.Errorf("SSH host key fingerprint mismatch (got %s, want %s)", ssh.FingerprintSHA256(key), cfg.HostKeyFingerprint)
			}
			return nil
		}
	}

	dialer := netguard.Dialer(15*time.Second, netguard.Options{BlockLoopback: true})
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("SSH TCP dial %s failed: %w", addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	sshCfg := &ssh.ClientConfig{
		User:            cfg.User,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hostKeyCB,
		Timeout:         15 * time.Second,
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = rawConn.Close()
		case <-done:
		}
	}()

	c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("SSH handshake with %s failed: %w", addr, err)
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("SSH session open failed: %w", err)
	}
	defer session.Close()

	if len(stdin) > 0 {
		session.Stdin = bytes.NewReader(stdin)
	}
	out, err := session.CombinedOutput(cmd)
	if err != nil {
		return out, err
	}
	return out, nil
}

// UploadFile atomically writes data to remotePath over SSH without requiring an external scp binary.
func UploadFile(ctx context.Context, cfg ClientConfig, remotePath string, data []byte, mode os.FileMode) error {
	if err := ValidatePath(remotePath); err != nil {
		return err
	}
	cmd := fmt.Sprintf("sh -c 'set -eu; tmp=\"$1.tmp.$$\"; umask 077; cat > \"$tmp\"; chmod %04o \"$tmp\"; mv -f \"$tmp\" \"$1\"' -- %s", mode&0o777, remotePath)
	out, err := Run(ctx, cfg, cmd, data)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("SSH file upload failed: %w (%s)", err, msg)
		}
		return fmt.Errorf("SSH file upload failed: %w", err)
	}
	return nil
}

func normalizeFingerprint(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "SHA256:")
	s = strings.TrimPrefix(s, "sha256:")
	return strings.TrimRight(s, "=")
}
