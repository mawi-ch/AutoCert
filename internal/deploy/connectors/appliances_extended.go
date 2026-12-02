package connectors

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/deploy"
	"github.com/mawi-ch/AutoCert/internal/sshutil"
)

func insecureHTTPClient(skipTLS bool, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: skipTLS}, // #nosec G402 -- explizit pro Target für Bootstrap-Certs konfigurierbar
		},
	}
}

// =============================================================================
// 1. Palo Alto Networks PAN-OS (XML API)
// =============================================================================

type PaloAltoConnector struct{}

type paloAltoConfig struct {
	BaseURL         string `json:"base_url"`
	CertName        string `json:"cert_name"`
	Commit          bool   `json:"commit"`
	InsecureSkipTLS bool   `json:"insecure_skip_tls"`
}

type paloAltoCreds struct {
	APIKey string `json:"api_key"`
}

func (p *PaloAltoConnector) Type() string { return "paloalto_panos" }

func (p *PaloAltoConnector) ValidateConfig(raw json.RawMessage) error {
	var cfg paloAltoConfig
	if err := json.Unmarshal(raw, &cfg); err != nil || strings.TrimSpace(cfg.BaseURL) == "" {
		return fmt.Errorf("paloalto_panos erfordert base_url")
	}
	return nil
}

func (p *PaloAltoConnector) Deploy(ctx context.Context, bundle deploy.CertBundle, rawCfg, rawCreds json.RawMessage) (*deploy.DeployResult, error) {
	var cfg paloAltoConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return nil, err
	}
	var creds paloAltoCreds
	if err := json.Unmarshal(rawCreds, &creds); err != nil || strings.TrimSpace(creds.APIKey) == "" {
		return nil, fmt.Errorf("paloalto_panos API Key fehlt im Vault")
	}
	certName := strings.TrimSpace(cfg.CertName)
	if certName == "" {
		certName = sanitizeObjName(bundle.CertName)
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	client := insecureHTTPClient(cfg.InsecureSkipTLS, 25*time.Second)

	uploadPart := func(cat, filename, content string) error {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, err := mw.CreateFormFile("file", filename)
		if err != nil {
			return err
		}
		_, _ = fw.Write([]byte(content))
		_ = mw.Close()

		u := fmt.Sprintf("%s/api/?type=import&category=%s&certificate-name=%s&format=pem&key=%s",
			base, cat, url.QueryEscape(certName), url.QueryEscape(creds.APIKey))
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, &buf)
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", mw.FormDataContentType())
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return fmt.Errorf("PAN-OS %s HTTP %d: %s", cat, resp.StatusCode, strings.TrimSpace(string(b)))
		}
		return nil
	}

	if err := uploadPart("certificate", certName+".pem", bundle.FullChainPEM); err != nil {
		return nil, err
	}
	if err := uploadPart("private-key", certName+".key", bundle.PrivateKeyPEM); err != nil {
		return nil, err
	}
	if cfg.Commit {
		cURL := fmt.Sprintf("%s/api/?type=commit&cmd=%s&key=%s", base, url.QueryEscape("<commit></commit>"), url.QueryEscape(creds.APIKey))
		if cReq, err := http.NewRequestWithContext(ctx, http.MethodGet, cURL, nil); err == nil {
			if cResp, cErr := client.Do(cReq); cErr == nil {
				cResp.Body.Close()
			}
		}
	}
	return &deploy.DeployResult{
		ObjectName: certName,
		Message:    fmt.Sprintf("Palo Alto PAN-OS Zertifikat '%s' importiert", certName),
		DeployedAt: time.Now().UTC(),
	}, nil
}

// =============================================================================
// 2. HAProxy (SSH kombiniertes PEM-Bundle + haproxy -c + Reload)
// =============================================================================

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
		return fmt.Errorf("haproxy erfordert host und bundle_path")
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
		return nil, fmt.Errorf("haproxy SSH Private Key fehlt im Vault")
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
		return nil, fmt.Errorf("haproxy SSH Deploy fehlgeschlagen (%v): %s", err, strings.TrimSpace(string(out)))
	}
	return &deploy.DeployResult{
		ObjectName: cfg.BundlePath,
		Message:    fmt.Sprintf("HAProxy PEM-Bundle auf %s aktualisiert & validiert", cfg.Host),
		DeployedAt: time.Now().UTC(),
	}, nil
}

// =============================================================================
// 3. Progress Kemp LoadMaster (REST API)
// =============================================================================

type KempConnector struct{}

type kempConfig struct {
	BaseURL         string `json:"base_url"`
	CertName        string `json:"cert_name"`
	InsecureSkipTLS bool   `json:"insecure_skip_tls"`
}

type kempCreds struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (k *KempConnector) Type() string { return "kemp_loadmaster" }

func (k *KempConnector) ValidateConfig(raw json.RawMessage) error {
	var cfg kempConfig
	if err := json.Unmarshal(raw, &cfg); err != nil || strings.TrimSpace(cfg.BaseURL) == "" {
		return fmt.Errorf("kemp_loadmaster erfordert base_url")
	}
	return nil
}

func (k *KempConnector) Deploy(ctx context.Context, bundle deploy.CertBundle, rawCfg, rawCreds json.RawMessage) (*deploy.DeployResult, error) {
	var cfg kempConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return nil, err
	}
	var creds kempCreds
	if err := json.Unmarshal(rawCreds, &creds); err != nil || creds.Username == "" || creds.Password == "" {
		return nil, fmt.Errorf("kemp_loadmaster Zugangsdaten fehlen im Vault")
	}
	certName := strings.TrimSpace(cfg.CertName)
	if certName == "" {
		certName = sanitizeObjName(bundle.CertName)
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	endpoint := fmt.Sprintf("%s/access/addcert?cert=%s&replace=1", base, url.QueryEscape(certName))

	body, _ := json.Marshal(map[string]string{
		"cert": bundle.FullChainPEM,
		"key":  bundle.PrivateKeyPEM,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(creds.Username, creds.Password)
	req.Header.Set("Content-Type", "application/json")

	resp, err := insecureHTTPClient(cfg.InsecureSkipTLS, 20*time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("Kemp API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return &deploy.DeployResult{
		ObjectName: certName,
		Message:    fmt.Sprintf("Kemp LoadMaster Zertifikat '%s' aktualisiert", certName),
		DeployedAt: time.Now().UTC(),
	}, nil
}

// =============================================================================
// 4. Sophos Firewall SFOS (XML API)
// =============================================================================

type SophosConnector struct{}

type sophosConfig struct {
	BaseURL         string `json:"base_url"`
	CertName        string `json:"cert_name"`
	InsecureSkipTLS bool   `json:"insecure_skip_tls"`
}

func (s *SophosConnector) Type() string { return "sophos_sfos" }

func (s *SophosConnector) ValidateConfig(raw json.RawMessage) error {
	var cfg sophosConfig
	if err := json.Unmarshal(raw, &cfg); err != nil || strings.TrimSpace(cfg.BaseURL) == "" {
		return fmt.Errorf("sophos_sfos erfordert base_url")
	}
	return nil
}

func (s *SophosConnector) Deploy(ctx context.Context, bundle deploy.CertBundle, rawCfg, rawCreds json.RawMessage) (*deploy.DeployResult, error) {
	var cfg sophosConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return nil, err
	}
	var creds kempCreds
	if err := json.Unmarshal(rawCreds, &creds); err != nil || creds.Username == "" || creds.Password == "" {
		return nil, fmt.Errorf("sophos_sfos Zugangsdaten fehlen im Vault")
	}
	certName := strings.TrimSpace(cfg.CertName)
	if certName == "" {
		certName = sanitizeObjName(bundle.CertName)
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")

	reqXML := fmt.Sprintf(`<Request><Login><Username>%s</Username><Password>%s</Password></Login><Set operation="update"><Certificate><Name>%s</Name><Action>UploadCertificate</Action><CertificateFormat>pem</CertificateFormat><CertificateFile>%s</CertificateFile><PrivateKeyFile>%s</PrivateKeyFile></Certificate></Set></Request>`,
		creds.Username, creds.Password, certName, bundle.FullChainPEM, bundle.PrivateKeyPEM)

	form := url.Values{}
	form.Set("reqxml", reqXML)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/webconsole/APIController", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := insecureHTTPClient(cfg.InsecureSkipTLS, 25*time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("Sophos SFOS API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return &deploy.DeployResult{
		ObjectName: certName,
		Message:    fmt.Sprintf("Sophos Firewall Zertifikat '%s' aktualisiert", certName),
		DeployedAt: time.Now().UTC(),
	}, nil
}

// =============================================================================
// 5. Synology DSM (WebAPI SYNO.Core.Certificate)
// =============================================================================

type SynologyConnector struct{}

type synologyConfig struct {
	BaseURL         string `json:"base_url"`
	Description     string `json:"description"`
	SetAsDefault    bool   `json:"set_as_default"`
	InsecureSkipTLS bool   `json:"insecure_skip_tls"`
}

func (s *SynologyConnector) Type() string { return "synology_dsm" }

func (s *SynologyConnector) ValidateConfig(raw json.RawMessage) error {
	var cfg synologyConfig
	if err := json.Unmarshal(raw, &cfg); err != nil || strings.TrimSpace(cfg.BaseURL) == "" {
		return fmt.Errorf("synology_dsm erfordert base_url")
	}
	return nil
}

func (s *SynologyConnector) Deploy(ctx context.Context, bundle deploy.CertBundle, rawCfg, rawCreds json.RawMessage) (*deploy.DeployResult, error) {
	var cfg synologyConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return nil, err
	}
	var creds kempCreds
	if err := json.Unmarshal(rawCreds, &creds); err != nil || creds.Username == "" || creds.Password == "" {
		return nil, fmt.Errorf("synology_dsm Zugangsdaten fehlen im Vault")
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	client := insecureHTTPClient(cfg.InsecureSkipTLS, 25*time.Second)

	loginURL := fmt.Sprintf("%s/webapi/auth.cgi?api=SYNO.API.Auth&version=3&method=login&account=%s&passwd=%s&session=Core&format=sid",
		base, url.QueryEscape(creds.Username), url.QueryEscape(creds.Password))
	lReq, err := http.NewRequestWithContext(ctx, http.MethodGet, loginURL, nil)
	if err != nil {
		return nil, err
	}
	lResp, err := client.Do(lReq)
	if err != nil {
		return nil, err
	}
	lBody, _ := io.ReadAll(io.LimitReader(lResp.Body, 4096))
	lResp.Body.Close()
	if lResp.StatusCode < 200 || lResp.StatusCode >= 300 {
		return nil, fmt.Errorf("Synology Auth HTTP %d", lResp.StatusCode)
	}
	var authRes struct {
		Success bool `json:"success"`
		Data    struct {
			SID string `json:"sid"`
		} `json:"data"`
	}
	_ = json.Unmarshal(lBody, &authRes)

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("api", "SYNO.Core.Certificate")
	_ = mw.WriteField("version", "1")
	_ = mw.WriteField("method", "import")
	_ = mw.WriteField("desc", cfg.Description)
	if cfg.SetAsDefault {
		_ = mw.WriteField("as_default", "true")
	}
	if authRes.Data.SID != "" {
		_ = mw.WriteField("_sid", authRes.Data.SID)
	}
	for field, content := range map[string]string{
		"key":        bundle.PrivateKeyPEM,
		"cert":       bundle.CertPEM,
		"inter_cert": bundle.ChainPEM,
	} {
		fw, _ := mw.CreateFormFile(field, field+".pem")
		_, _ = fw.Write([]byte(content))
	}
	_ = mw.Close()

	iReq, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/webapi/entry.cgi", &buf)
	if err != nil {
		return nil, err
	}
	iReq.Header.Set("Content-Type", mw.FormDataContentType())
	iResp, err := client.Do(iReq)
	if err != nil {
		return nil, err
	}
	defer iResp.Body.Close()
	if iResp.StatusCode < 200 || iResp.StatusCode >= 300 {
		return nil, fmt.Errorf("Synology Certificate Import HTTP %d", iResp.StatusCode)
	}
	return &deploy.DeployResult{
		ObjectName: cfg.Description,
		Message:    "Synology DSM Zertifikat über WebAPI importiert",
		DeployedAt: time.Now().UTC(),
	}, nil
}

// =============================================================================
// 6. F5 BIG-IP (iControl REST)
// =============================================================================

type F5Connector struct{}

type f5Config struct {
	BaseURL         string `json:"base_url"`
	CertName        string `json:"cert_name"`
	InsecureSkipTLS bool   `json:"insecure_skip_tls"`
}

func (f *F5Connector) Type() string { return "f5_bigip" }

func (f *F5Connector) ValidateConfig(raw json.RawMessage) error {
	var cfg f5Config
	if err := json.Unmarshal(raw, &cfg); err != nil || strings.TrimSpace(cfg.BaseURL) == "" {
		return fmt.Errorf("f5_bigip erfordert base_url")
	}
	return nil
}

func (f *F5Connector) Deploy(ctx context.Context, bundle deploy.CertBundle, rawCfg, rawCreds json.RawMessage) (*deploy.DeployResult, error) {
	var cfg f5Config
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return nil, err
	}
	var creds kempCreds
	if err := json.Unmarshal(rawCreds, &creds); err != nil || creds.Username == "" || creds.Password == "" {
		return nil, fmt.Errorf("f5_bigip Zugangsdaten fehlen im Vault")
	}
	certName := strings.TrimSpace(cfg.CertName)
	if certName == "" {
		certName = sanitizeObjName(bundle.CertName)
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	client := insecureHTTPClient(cfg.InsecureSkipTLS, 25*time.Second)

	upload := func(kind, pemData string) error {
		payload, _ := json.Marshal(map[string]any{
			"command":         "install",
			"name":            certName,
			"from-local-file": pemData,
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/mgmt/tm/sys/crypto/%s", base, kind), bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.SetBasicAuth(creds.Username, creds.Password)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return fmt.Errorf("F5 iControl %s HTTP %d: %s", kind, resp.StatusCode, strings.TrimSpace(string(b)))
		}
		return nil
	}

	if err := upload("cert", bundle.FullChainPEM); err != nil {
		return nil, err
	}
	if err := upload("key", bundle.PrivateKeyPEM); err != nil {
		return nil, err
	}
	return &deploy.DeployResult{
		ObjectName: certName,
		Message:    fmt.Sprintf("F5 BIG-IP Zertifikat & Key '%s' per iControl REST installiert", certName),
		DeployedAt: time.Now().UTC(),
	}, nil
}

func sanitizeObjName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, " ", "_")
	if s == "" {
		return "autocert_cert"
	}
	return s
}
