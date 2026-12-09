package connectors

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/deploy"
	"github.com/mawi-ch/AutoCert/internal/sshutil"
)

// HAProxyConnector copies a combined PEM bundle over SSH, checks the configuration and reloads HAProxy.
type HAProxyConnector struct{}

type haProxyConfig struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	User          string `json:"user"`
	BundlePath    string `json:"bundle_path"`
	TestCommand   string `json:"test_command"`
	ReloadCommand string `json:"reload_command"`
}

func (h *HAProxyConnector) Type() string { return "haproxy" }

func (h *HAProxyConnector) ValidateConfig(raw json.RawMessage) error {
	var cfg haProxyConfig
	if err := json.Unmarshal(raw, &cfg); err != nil || strings.TrimSpace(cfg.Host) == "" || strings.TrimSpace(cfg.BundlePath) == "" {
		return fmt.Errorf("haproxy requires host and bundle_path")
	}
	return nil
}

func (h *HAProxyConnector) Deploy(ctx context.Context, bundle deploy.CertBundle, rawCfg, rawCreds json.RawMessage) (*deploy.DeployResult, error) {
	var cfg haProxyConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return nil, err
	}
	var creds sshCreds
	if err := json.Unmarshal(rawCreds, &creds); err != nil || creds.PrivateKeyPEM == "" {
		return nil, fmt.Errorf("haproxy SSH private key missing in the vault")
	}
	if cfg.Port <= 0 {
		cfg.Port = 22
	}
	if cfg.User == "" {
		cfg.User = "autocert"
	}
	if err := sshutil.ValidateTarget(cfg.User, cfg.Host, cfg.Port); err != nil {
		return nil, err
	}
	if err := sshutil.ValidatePath(cfg.BundlePath); err != nil {
		return nil, err
	}
	if cfg.TestCommand == "" {
		cfg.TestCommand = "sudo haproxy -c -f /etc/haproxy/haproxy.cfg"
	}
	if cfg.ReloadCommand == "" {
		cfg.ReloadCommand = "sudo systemctl reload haproxy"
	}

	tmpKey, err := os.CreateTemp("", "autocert-haproxy-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmpKey.Name())
	_ = tmpKey.Chmod(0o600)
	_, _ = tmpKey.WriteString(creds.PrivateKeyPEM)
	_ = tmpKey.Close()

	combined := strings.TrimSpace(bundle.FullChainPEM) + "\n" + strings.TrimSpace(bundle.PrivateKeyPEM) + "\n"
	b64 := base64.StdEncoding.EncodeToString([]byte(combined))
	remoteCmd := fmt.Sprintf("echo %s | base64 -d | sudo tee %s >/dev/null && sudo chmod 600 %s && %s && %s",
		b64, cfg.BundlePath, cfg.BundlePath, cfg.TestCommand, cfg.ReloadCommand)

	cmd := exec.CommandContext(ctx, "ssh",
		"-i", tmpKey.Name(),
		"-p", fmt.Sprintf("%d", cfg.Port),
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"--",
		fmt.Sprintf("%s@%s", cfg.User, cfg.Host),
		remoteCmd,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("haproxy SSH deploy failed (%v): %s", err, strings.TrimSpace(string(out)))
	}
	return &deploy.DeployResult{
		ObjectName: cfg.BundlePath,
		MessageKey: "msg.deploy.ok_haproxy", MessageArgs: []any{cfg.Host},
		DeployedAt: time.Now().UTC(),
	}, nil
}
