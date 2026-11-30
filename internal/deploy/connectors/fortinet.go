package connectors

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/deploy"
)

// =============================================================================
// 1. FortiGate Konnektor (FortiOS REST API v2 inkl. VDOM, SSL-VPN, Admin-GUI & VIP)
// =============================================================================

type FortiGateConnector struct{}

type fortiGateConfig struct {
	BaseURL         string   `json:"base_url"` // z. B. https://fw01.intern.lan:8443
	VDOM            string   `json:"vdom"`     // Standard: "root"
	BindSSLVPN      bool     `json:"bind_sslvpn"`
	BindAdminGUI    bool     `json:"bind_admin_gui"`
	BindVIPNames    []string `json:"bind_vip_names"`
	InsecureSkipTLS bool     `json:"insecure_skip_tls"`
}

type fortiCredentials struct {
	APIToken string `json:"api_token"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

func (f *FortiGateConnector) Type() string { return "fortigate" }

func (f *FortiGateConnector) ValidateConfig(raw json.RawMessage) error {
	var cfg fortiGateConfig
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg.BaseURL == "" {
		return errors.New("fortigate erfordert base_url")
	}
	return nil
}

func (f *FortiGateConnector) Deploy(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage, rawCreds json.RawMessage) (*deploy.DeployResult, error) {
	var cfg fortiGateConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return nil, err
	}
	var creds fortiCredentials
	if err := json.Unmarshal(rawCreds, &creds); err != nil || creds.APIToken == "" {
		return nil, errors.New("fortigate erfordert api_token")
	}
	if cfg.VDOM == "" {
		cfg.VDOM = "root"
	}

	client := newApplianceHTTPClient(cfg.InsecureSkipTLS)
	base := strings.TrimRight(cfg.BaseURL, "/")
	certObjName := fmt.Sprintf("autocert_%s", time.Now().UTC().Format("20060102_150405"))

	// Schritt 1: Lokales Zertifikat + Private Key per FortiOS Monitor API importieren
	importBody, _ := json.Marshal(map[string]any{
		"type":              "regular",
		"certname":          certObjName,
		"scope":             "vdom",
		"file_content":      base64.StdEncoding.EncodeToString([]byte(bundle.FullChainPEM)),
		"key_file_content":  base64.StdEncoding.EncodeToString([]byte(bundle.PrivateKeyPEM)),
	})
	importURL := fmt.Sprintf("%s/api/v2/monitor/vpn-certificate/local/import?vdom=%s", base, url.QueryEscape(cfg.VDOM))
	if err := doFortiRequest(ctx, client, http.MethodPost, importURL, creds.APIToken, importBody); err != nil {
		return nil, fmt.Errorf("fortigate cert-import fehlgeschlagen: %w", err)
	}

	// Schritt 2: Nahtloses Umbinden auf SSL-VPN, Admin-HTTPS-GUI und Firewall-VIPs
	if cfg.BindSSLVPN {
		body, _ := json.Marshal(map[string]string{"servercert": certObjName})
		u := fmt.Sprintf("%s/api/v2/cmdb/vpn.ssl/settings?vdom=%s", base, url.QueryEscape(cfg.VDOM))
		if err := doFortiRequest(ctx, client, http.MethodPut, u, creds.APIToken, body); err != nil {
			return nil, fmt.Errorf("fortigate SSL-VPN Binding fehlgeschlagen: %w", err)
		}
	}
	if cfg.BindAdminGUI {
		body, _ := json.Marshal(map[string]string{"admin-server-cert": certObjName})
		u := fmt.Sprintf("%s/api/v2/cmdb/system/global", base)
		if err := doFortiRequest(ctx, client, http.MethodPut, u, creds.APIToken, body); err != nil {
			return nil, fmt.Errorf("fortigate Admin-GUI Binding fehlgeschlagen: %w", err)
		}
	}
	for _, vip := range cfg.BindVIPNames {
		body, _ := json.Marshal(map[string]string{"ssl-certificate": certObjName})
		u := fmt.Sprintf("%s/api/v2/cmdb/firewall/vip/%s?vdom=%s", base, url.PathEscape(vip), url.QueryEscape(cfg.VDOM))
		if err := doFortiRequest(ctx, client, http.MethodPut, u, creds.APIToken, body); err != nil {
			return nil, fmt.Errorf("fortigate VIP %q Binding fehlgeschlagen: %w", vip, err)
		}
	}

	return &deploy.DeployResult{
		ObjectName: certObjName,
		Message:    "FortiGate Zertifikat importiert und Dienste nahtlos umgebunden",
		DeployedAt: time.Now().UTC(),
	}, nil
}

// =============================================================================
// 2. FortiMail Konnektor (FortiMail REST API für SMTP/STARTTLS & Webmail/Admin)
// =============================================================================

type FortiMailConnector struct{}

func (f *FortiMailConnector) Type() string { return "fortimail" }

func (f *FortiMailConnector) ValidateConfig(raw json.RawMessage) error {
	var cfg struct {
		BaseURL string `json:"base_url"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg.BaseURL == "" {
		return errors.New("fortimail erfordert base_url")
	}
	return nil
}

func (f *FortiMailConnector) Deploy(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage, rawCreds json.RawMessage) (*deploy.DeployResult, error) {
	var cfg struct {
		BaseURL         string `json:"base_url"`
		SetDefaultSMTP  bool   `json:"set_default_smtp"`
		InsecureSkipTLS bool   `json:"insecure_skip_tls"`
	}
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return nil, err
	}
	var creds fortiCredentials
	_ = json.Unmarshal(rawCreds, &creds)
	if creds.APIToken == "" && creds.Username == "" {
		return nil, errors.New("fortimail erfordert api_token oder username/password")
	}

	client := newApplianceHTTPClient(cfg.InsecureSkipTLS)
	base := strings.TrimRight(cfg.BaseURL, "/")
	certName := fmt.Sprintf("autocert_%s", time.Now().UTC().Format("20060102_150405"))

	importBody, _ := json.Marshal(map[string]any{
		"name":        certName,
		"certificate": bundle.FullChainPEM,
		"private_key": bundle.PrivateKeyPEM,
	})
	if err := doFortiRequest(ctx, client, http.MethodPost, base+"/api/v1/CertLocal/"+certName, creds.APIToken, importBody); err != nil {
		return nil, fmt.Errorf("fortimail zertifikatsimport fehlgeschlagen: %w", err)
	}

	if cfg.SetDefaultSMTP {
		bindBody, _ := json.Marshal(map[string]any{"default_certificate": certName})
		if err := doFortiRequest(ctx, client, http.MethodPut, base+"/api/v1/SysCertificateSetting", creds.APIToken, bindBody); err != nil {
			return nil, fmt.Errorf("fortimail default-binding fehlgeschlagen: %w", err)
		}
	}

	return &deploy.DeployResult{
		ObjectName: certName,
		Message:    "FortiMail Lokales Zertifikat installiert und aktiviert",
		DeployedAt: time.Now().UTC(),
	}, nil
}

// =============================================================================
// 3. FortiPAM Konnektor (FortiPAM REST API v2 für Web-GUI & ZTNA/PAM-Gateway)
// =============================================================================

type FortiPAMConnector struct{}

func (f *FortiPAMConnector) Type() string { return "fortipam" }

func (f *FortiPAMConnector) ValidateConfig(raw json.RawMessage) error {
	var cfg struct {
		BaseURL string `json:"base_url"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg.BaseURL == "" {
		return errors.New("fortipam erfordert base_url")
	}
	return nil
}

func (f *FortiPAMConnector) Deploy(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage, rawCreds json.RawMessage) (*deploy.DeployResult, error) {
	var cfg struct {
		BaseURL         string `json:"base_url"`
		BindAdminGUI    bool   `json:"bind_admin_gui"`
		BindPAMGateway  bool   `json:"bind_pam_gateway"`
		InsecureSkipTLS bool   `json:"insecure_skip_tls"`
	}
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return nil, err
	}
	var creds fortiCredentials
	if err := json.Unmarshal(rawCreds, &creds); err != nil || creds.APIToken == "" {
		return nil, errors.New("fortipam erfordert api_token")
	}

	client := newApplianceHTTPClient(cfg.InsecureSkipTLS)
	base := strings.TrimRight(cfg.BaseURL, "/")
	certObjName := fmt.Sprintf("autocert_pam_%s", time.Now().UTC().Format("20060102_150405"))

	importBody, _ := json.Marshal(map[string]any{
		"type":             "regular",
		"certname":         certObjName,
		"scope":            "global",
		"file_content":     base64.StdEncoding.EncodeToString([]byte(bundle.FullChainPEM)),
		"key_file_content": base64.StdEncoding.EncodeToString([]byte(bundle.PrivateKeyPEM)),
	})
	if err := doFortiRequest(ctx, client, http.MethodPost, base+"/api/v2/monitor/vpn-certificate/local/import", creds.APIToken, importBody); err != nil {
		return nil, fmt.Errorf("fortipam cert-import fehlgeschlagen: %w", err)
	}

	if cfg.BindAdminGUI {
		body, _ := json.Marshal(map[string]string{"admin-server-cert": certObjName})
		if err := doFortiRequest(ctx, client, http.MethodPut, base+"/api/v2/cmdb/system/global", creds.APIToken, body); err != nil {
			return nil, fmt.Errorf("fortipam Admin-GUI Binding fehlgeschlagen: %w", err)
		}
	}
	if cfg.BindPAMGateway {
		body, _ := json.Marshal(map[string]string{"server-cert": certObjName})
		if err := doFortiRequest(ctx, client, http.MethodPut, base+"/api/v2/cmdb/ztna/web-portal", creds.APIToken, body); err != nil {
			return nil, fmt.Errorf("fortipam Gateway Binding fehlgeschlagen: %w", err)
		}
	}

	return &deploy.DeployResult{
		ObjectName: certObjName,
		Message:    "FortiPAM Zertifikat importiert und gebunden",
		DeployedAt: time.Now().UTC(),
	}, nil
}

func newApplianceHTTPClient(insecure bool) *http.Client {
	return &http.Client{
		Timeout: 25 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: insecure, // Nur bei initialem Bootstrap selbstsignierter Appliances aktivierbar
			},
		},
	}
}

func doFortiRequest(ctx context.Context, client *http.Client, method, targetURL, apiToken string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if apiToken != "" {
		req.Header.Set("Authorization", "Bearer "+apiToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(respBody))
	}
	return nil
}
