package connectors

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/deploy"
	"github.com/mawi-ch/AutoCert/internal/sshutil"
)

// HAProxyConnector copies a combined PEM bundle over SSH, checks the configuration and reloads HAProxy.
type HAProxyConnector struct{}

type haProxyConfig struct {
	Host               string `json:"host"`
	Port               int    `json:"port"`
	User               string `json:"user"`
	BundlePath         string `json:"bundle_path"`
	TestCommand        string `json:"test_command"`
	ReloadCommand      string `json:"reload_command"`
	HostKeyFingerprint string `json:"host_key_fingerprint,omitempty"`
}

func (h *HAProxyConnector) Type() string { return "haproxy" }

func (h *HAProxyConnector) ValidateConfig(raw json.RawMessage) error {
	var cfg haProxyConfig
	if err := json.Unmarshal(raw, &cfg); err != nil || strings.TrimSpace(cfg.Host) == "" || strings.TrimSpace(cfg.BundlePath) == "" {
		return i18n.New("msg.deploy.haproxy_config_incomplete")
	}
	port := cfg.Port
	if port <= 0 {
		port = 22
	}
	user := cfg.User
	if user == "" {
		user = "autocert"
	}
	if err := sshutil.ValidateTarget(user, cfg.Host, port); err != nil {
		return err
	}
	if err := sshutil.ValidatePath(cfg.BundlePath); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.TestCommand) != "" {
		if err := sshutil.ValidateRemoteCommand(cfg.TestCommand); err != nil {
			return err
		}
	}
	if strings.TrimSpace(cfg.ReloadCommand) != "" {
		if err := sshutil.ValidateRemoteCommand(cfg.ReloadCommand); err != nil {
			return err
		}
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
		return nil, i18n.New("msg.deploy.ssh_key_missing")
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
	if err := sshutil.ValidateRemoteCommand(cfg.TestCommand); err != nil {
		return nil, err
	}
	if err := sshutil.ValidateRemoteCommand(cfg.ReloadCommand); err != nil {
		return nil, err
	}

	combined := strings.TrimSpace(bundle.FullChainPEM) + "\n" + strings.TrimSpace(bundle.PrivateKeyPEM) + "\n"
	b64 := base64.StdEncoding.EncodeToString([]byte(combined))
	// Execute script via stdin ("sh -s") so the base64 private key never enters remote process command lines.
	remoteScript := fmt.Sprintf(`set -eu
umask 077
cp -pf %q %q.bak 2>/dev/null || true
cat <<'__AUTOCERT_EOF__' | base64 -d | sudo tee %q.new >/dev/null
%s
__AUTOCERT_EOF__
sudo chmod 600 %q.new
sudo mv -f %q.new %q
if ! (%s) || ! (%s); then
  if [ -f %q.bak ]; then
    sudo mv -f %q.bak %q 2>/dev/null || true
  fi
  exit 42
fi
rm -f %q.bak 2>/dev/null || true
`, cfg.BundlePath, cfg.BundlePath,
		cfg.BundlePath, b64,
		cfg.BundlePath,
		cfg.BundlePath, cfg.BundlePath,
		cfg.TestCommand, cfg.ReloadCommand,
		cfg.BundlePath, cfg.BundlePath, cfg.BundlePath,
		cfg.BundlePath,
	)

	out, err := sshutil.Run(ctx, sshutil.ClientConfig{
		User:               cfg.User,
		Host:               cfg.Host,
		Port:               cfg.Port,
		PrivateKeyPEM:      creds.PrivateKeyPEM,
		HostKeyFingerprint: cfg.HostKeyFingerprint,
	}, "sh -s", []byte(remoteScript))
	if err != nil {
		return nil, fmt.Errorf("haproxy SSH deploy failed (%v): %s", err, strings.TrimSpace(string(out)))
	}
	return &deploy.DeployResult{
		ObjectName: cfg.BundlePath,
		MessageKey: "msg.deploy.ok_haproxy", MessageArgs: []any{cfg.Host},
		DeployedAt: time.Now().UTC(),
	}, nil
}
