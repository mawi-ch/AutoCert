package connectors

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/deploy"
	"github.com/mawi-ch/AutoCert/internal/netguard"
	"github.com/mawi-ch/AutoCert/internal/sshutil"
)

// =============================================================================
// SSH web server connector for NGINX & Apache (including config test & auto rollback)
// =============================================================================

type SSHWebserverConnector struct {
	ServerKind string // "ssh_nginx" or "ssh_apache"
}

type sshWebConfig struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	User          string `json:"user"`
	FullChainPath string `json:"fullchain_path"` // e.g. /etc/nginx/ssl/app.fullchain.pem
	PrivKeyPath   string `json:"privkey_path"`   // e.g. /etc/nginx/ssl/app.key
	TestCommand   string `json:"test_command"`   // default: "sudo nginx -t" or "sudo apachectl configtest"
	ReloadCommand string `json:"reload_command"` // default: "sudo systemctl reload nginx"
}

type sshCreds struct {
	PrivateKeyPEM string `json:"private_key_pem"`
}

func (s *SSHWebserverConnector) Type() string { return s.ServerKind }

func writeTempSSHKey(prefix, pemData string) (string, error) {
	f, err := os.CreateTemp("", prefix)
	if err != nil {
		return "", err
	}
	name := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if _, err := f.WriteString(pemData); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

func (s *SSHWebserverConnector) ValidateConfig(raw json.RawMessage) error {
	var cfg sshWebConfig
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg.Host == "" || cfg.FullChainPath == "" || cfg.PrivKeyPath == "" {
		return fmt.Errorf("%s requires host, fullchain_path and privkey_path", s.ServerKind)
	}
	port := cfg.Port
	if port == 0 {
		port = 22
	}
	user := cfg.User
	if user == "" {
		user = "autocert"
	}
	if err := sshutil.ValidateTarget(user, cfg.Host, port); err != nil {
		return err
	}
	if err := sshutil.ValidatePath(cfg.FullChainPath); err != nil {
		return err
	}
	if err := sshutil.ValidatePath(cfg.PrivKeyPath); err != nil {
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

func (s *SSHWebserverConnector) Deploy(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage, rawCreds json.RawMessage) (*deploy.DeployResult, error) {
	var cfg sshWebConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return nil, err
	}
	var creds sshCreds
	if err := json.Unmarshal(rawCreds, &creds); err != nil || creds.PrivateKeyPEM == "" {
		return nil, errors.New("SSH deployment requires private_key_pem")
	}
	if cfg.Port == 0 {
		cfg.Port = 22
	}
	if cfg.User == "" {
		cfg.User = "autocert"
	}
	if err := sshutil.ValidateTarget(cfg.User, cfg.Host, cfg.Port); err != nil {
		return nil, err
	}
	if err := sshutil.ValidatePath(cfg.FullChainPath); err != nil {
		return nil, err
	}
	if err := sshutil.ValidatePath(cfg.PrivKeyPath); err != nil {
		return nil, err
	}
	if cfg.TestCommand == "" {
		if s.ServerKind == "ssh_apache" {
			cfg.TestCommand = "sudo apachectl configtest"
		} else {
			cfg.TestCommand = "sudo nginx -t"
		}
	}
	if cfg.ReloadCommand == "" {
		if s.ServerKind == "ssh_apache" {
			cfg.ReloadCommand = "sudo systemctl reload apache2 || sudo systemctl reload httpd"
		} else {
			cfg.ReloadCommand = "sudo systemctl reload nginx"
		}
	}
	if err := sshutil.ValidateRemoteCommand(cfg.TestCommand); err != nil {
		return nil, err
	}
	if err := sshutil.ValidateRemoteCommand(cfg.ReloadCommand); err != nil {
		return nil, err
	}

	keyPath, err := writeTempSSHKey("autocert-sshkey-*", creds.PrivateKeyPEM)
	if err != nil {
		return nil, err
	}
	defer os.Remove(keyPath)

	// Atomic remote script with backup, file permissions 0600, pre-reload config test and automatic rollback!
	certB64 := base64.StdEncoding.EncodeToString([]byte(bundle.FullChainPEM))
	privB64 := base64.StdEncoding.EncodeToString([]byte(bundle.PrivateKeyPEM))
	remoteScript := fmt.Sprintf(`set -eu
cp -f %q %q.bak 2>/dev/null || true
cp -f %q %q.bak 2>/dev/null || true
umask 077
echo %q | base64 -d > %q.new
echo %q | base64 -d > %q.new
chmod 0644 %q.new
chmod 0600 %q.new
mv -f %q.new %q
mv -f %q.new %q
if ! (%s); then
  mv -f %q.bak %q 2>/dev/null || true
  mv -f %q.bak %q 2>/dev/null || true
  exit 42
fi
%s
`, cfg.FullChainPath, cfg.FullChainPath,
		cfg.PrivKeyPath, cfg.PrivKeyPath,
		certB64, cfg.FullChainPath,
		privB64, cfg.PrivKeyPath,
		cfg.FullChainPath, cfg.PrivKeyPath,
		cfg.FullChainPath, cfg.FullChainPath,
		cfg.PrivKeyPath, cfg.PrivKeyPath,
		cfg.TestCommand,
		cfg.FullChainPath, cfg.FullChainPath,
		cfg.PrivKeyPath, cfg.PrivKeyPath,
		cfg.ReloadCommand,
	)

	cmd := exec.CommandContext(ctx, "ssh",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-p", fmt.Sprintf("%d", cfg.Port),
		"-i", keyPath,
		"--",
		fmt.Sprintf("%s@%s", cfg.User, cfg.Host),
		"sh -s",
	)
	cmd.Stdin = strings.NewReader(remoteScript)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%s rollout failed (automatic rollback done): %w (%s)", s.ServerKind, err, string(out))
	}

	return &deploy.DeployResult{
		ObjectName: cfg.FullChainPath,
		MessageKey: "msg.deploy.ok_ssh_reload", MessageArgs: []any{s.ServerKind},
		DeployedAt: time.Now().UTC(),
	}, nil
}

// =============================================================================
// WinRM (JEA) – replaced by WinRMConnector ("winrm")
// =============================================================================

// WinRMJEAConnector stays registered so existing target systems get a clear message:
// the former variant only passed the thumbprint and could never install a certificate.
type WinRMJEAConnector struct{}

var errWinRMJEAReplaced = errors.New("the type winrm_jea is no longer supported – please recreate the target system with the template \"Windows Server via WinRM (agentless)\"")

func (w *WinRMJEAConnector) Type() string { return "winrm_jea" }

func (w *WinRMJEAConnector) ValidateConfig(json.RawMessage) error { return errWinRMJEAReplaced }

func (w *WinRMJEAConnector) Deploy(context.Context, deploy.CertBundle, json.RawMessage, json.RawMessage) (*deploy.DeployResult, error) {
	return nil, errWinRMJEAReplaced
}

// =============================================================================
// Cloud & Signed Webhook Konnektor (Azure Key Vault / AWS / Custom Automation)
// =============================================================================

type CloudWebhookConnector struct{}

func (c *CloudWebhookConnector) Type() string { return "cloud_webhook" }

func validateWebhookHTTPSURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("cloud_webhook url must use https://")
	}
	return nil
}

func (c *CloudWebhookConnector) ValidateConfig(raw json.RawMessage) error {
	var cfg struct {
		Provider string `json:"provider"` // "azure_keyvault" or "signed_webhook"
		URL      string `json:"url"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg.URL == "" {
		return errors.New("cloud_webhook requires provider and url")
	}
	return validateWebhookHTTPSURL(cfg.URL)
}

func (c *CloudWebhookConnector) Deploy(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage, rawCreds json.RawMessage) (*deploy.DeployResult, error) {
	var cfg struct {
		Provider string `json:"provider"`
		URL      string `json:"url"`
	}
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return nil, err
	}
	if err := validateWebhookHTTPSURL(cfg.URL); err != nil {
		return nil, err
	}
	var creds struct {
		BearerToken string `json:"bearer_token"`
		HMACSecret  string `json:"hmac_secret"`
	}
	_ = json.Unmarshal(rawCreds, &creds)

	var body []byte
	if cfg.Provider == "azure_keyvault" {
		// Azure Key Vault REST API 7.4 PEM Certificate Import
		combinedPEM := bundle.FullChainPEM + "\n" + bundle.PrivateKeyPEM
		body, _ = json.Marshal(map[string]any{
			"value": base64.StdEncoding.EncodeToString([]byte(combinedPEM)),
			"policy": map[string]any{
				"secret_props": map[string]string{"contentType": "application/x-pem-file"},
			},
		})
	} else {
		body, _ = json.Marshal(bundle)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if creds.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+creds.BearerToken)
	}
	if creds.HMACSecret != "" {
		mac := hmac.New(sha256.New, []byte(creds.HMACSecret))
		mac.Write(body)
		req.Header.Set("X-AutoCert-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	client := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			Proxy:       http.ProxyFromEnvironment,
			DialContext: netguard.Dialer(15*time.Second, netguard.Options{BlockLoopback: true}).DialContext,
		},
		CheckRedirect: netguard.NoRedirects,
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("cloud/webhook HTTP %d", resp.StatusCode)
	}
	return &deploy.DeployResult{
		ObjectName: cfg.Provider,
		MessageKey: "msg.deploy.ok_cloud",
		DeployedAt: time.Now().UTC(),
	}, nil
}
