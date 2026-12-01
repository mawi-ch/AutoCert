package connectors

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/deploy"
)

// =============================================================================
// Proxmox VE & Proxmox Backup Server (REST API)
// =============================================================================

type ProxmoxConnector struct {
	Kind string // "proxmox_ve" oder "proxmox_pbs"
}

type proxmoxConfig struct {
	BaseURL         string `json:"base_url"`
	Node            string `json:"node"`
	InsecureSkipTLS bool   `json:"insecure_skip_tls"`
}

type proxmoxCreds struct {
	APIToken string `json:"api_token"` // PVE: user@pam!tokenid=uuid  | PBS: user@pbs!tokenid:secret
}

func (p *ProxmoxConnector) Type() string { return p.Kind }

func (p *ProxmoxConnector) ValidateConfig(raw json.RawMessage) error {
	var cfg proxmoxConfig
	if err := json.Unmarshal(raw, &cfg); err != nil || strings.TrimSpace(cfg.BaseURL) == "" {
		return fmt.Errorf("%s erfordert base_url (z. B. https://pve01.example.com:8006)", p.Kind)
	}
	if p.Kind == "proxmox_ve" && strings.TrimSpace(cfg.Node) == "" {
		return fmt.Errorf("proxmox_ve erfordert den Proxmox Node-Namen (z. B. pve01)")
	}
	return nil
}

func (p *ProxmoxConnector) Deploy(ctx context.Context, bundle deploy.CertBundle, rawCfg, rawCreds json.RawMessage) (*deploy.DeployResult, error) {
	var cfg proxmoxConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return nil, err
	}
	var creds proxmoxCreds
	if err := json.Unmarshal(rawCreds, &creds); err != nil || strings.TrimSpace(creds.APIToken) == "" {
		return nil, fmt.Errorf("%s API-Token fehlt im Vault", p.Kind)
	}

	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	node := strings.TrimSpace(cfg.Node)
	if node == "" {
		node = "localhost"
	}

	endpoint := fmt.Sprintf("%s/api2/json/nodes/%s/certificates/custom", base, node)
	authHeader := "PVEAPIToken=" + strings.TrimSpace(creds.APIToken)
	if p.Kind == "proxmox_pbs" {
		endpoint = fmt.Sprintf("%s/api2/json/nodes/%s/certificates/custom", base, node)
		authHeader = "PBSAPIToken=" + strings.TrimSpace(creds.APIToken)
	}

	payload, _ := json.Marshal(map[string]any{
		"certificates": bundle.FullChainPEM,
		"key":          bundle.PrivateKeyPEM,
		"force":        1,
		"restart":      1,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", authHeader)
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{
		Timeout: 25 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.InsecureSkipTLS}, // #nosec G402 -- explizit pro Target für Bootstrap-Certs konfigurierbar
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("%s API HTTP %d: %s", p.Kind, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return &deploy.DeployResult{
		ObjectName: node,
		Message:    fmt.Sprintf("%s Zertifikat auf Node '%s' installiert & Proxy neu gestartet", p.Kind, node),
		DeployedAt: time.Now().UTC(),
	}, nil
}

// =============================================================================
// VMware vCenter Server (vSphere REST API) & ESXi Host
// =============================================================================

type VMwareConnector struct {
	Kind string // "vmware_vcenter" oder "vmware_esxi"
}

type vmwareConfig struct {
	BaseURL         string `json:"base_url"`
	InsecureSkipTLS bool   `json:"insecure_skip_tls"`
}

type vmwareCreds struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (v *VMwareConnector) Type() string { return v.Kind }

func (v *VMwareConnector) ValidateConfig(raw json.RawMessage) error {
	var cfg vmwareConfig
	if err := json.Unmarshal(raw, &cfg); err != nil || strings.TrimSpace(cfg.BaseURL) == "" {
		return fmt.Errorf("%s erfordert base_url (z. B. https://vcenter.example.com)", v.Kind)
	}
	return nil
}

func (v *VMwareConnector) Deploy(ctx context.Context, bundle deploy.CertBundle, rawCfg, rawCreds json.RawMessage) (*deploy.DeployResult, error) {
	var cfg vmwareConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return nil, err
	}
	var creds vmwareCreds
	if err := json.Unmarshal(rawCreds, &creds); err != nil || strings.TrimSpace(creds.Username) == "" || creds.Password == "" {
		return nil, fmt.Errorf("%s Zugangsdaten (username/password) fehlen im Vault", v.Kind)
	}

	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.InsecureSkipTLS}, // #nosec G402 -- explizit pro Target für Bootstrap-Certs konfigurierbar
		},
	}

	if v.Kind == "vmware_vcenter" {
		// 1. vSphere REST Session eröffnen
		sReq, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/session", nil)
		if err != nil {
			return nil, err
		}
		sReq.SetBasicAuth(creds.Username, creds.Password)
		sResp, err := client.Do(sReq)
		if err != nil {
			return nil, err
		}
		sBody, _ := io.ReadAll(io.LimitReader(sResp.Body, 1024))
		sResp.Body.Close()
		if sResp.StatusCode < 200 || sResp.StatusCode >= 300 {
			return nil, fmt.Errorf("vCenter Session HTTP %d: %s", sResp.StatusCode, strings.TrimSpace(string(sBody)))
		}
		var sessionToken string
		_ = json.Unmarshal(sBody, &sessionToken)
		if sessionToken == "" {
			sessionToken = strings.Trim(strings.TrimSpace(string(sBody)), `"`)
		}

		// 2. Machine SSL Zertifikat über Certificate-Management API ersetzen
		payload, _ := json.Marshal(map[string]any{
			"cert":      bundle.CertPEM,
			"key":       bundle.PrivateKeyPEM,
			"root_cert": bundle.ChainPEM,
		})
		cReq, err := http.NewRequestWithContext(ctx, http.MethodPut, base+"/api/vcenter/certificate-management/vcenter/tls", bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		cReq.Header.Set("vmware-api-session-id", sessionToken)
		cReq.Header.Set("Content-Type", "application/json")
		cResp, err := client.Do(cReq)
		if err != nil {
			return nil, err
		}
		defer cResp.Body.Close()
		if cResp.StatusCode < 200 || cResp.StatusCode >= 300 {
			cBody, _ := io.ReadAll(io.LimitReader(cResp.Body, 512))
			return nil, fmt.Errorf("vCenter TLS Replace HTTP %d: %s", cResp.StatusCode, strings.TrimSpace(string(cBody)))
		}
		return &deploy.DeployResult{
			ObjectName: "vcenter-machine-ssl",
			Message:    "VMware vCenter Machine-SSL Zertifikat via REST API aktualisiert",
			DeployedAt: time.Now().UTC(),
		}, nil
	}

	// VMware ESXi Host SSL endpoint
	payload, _ := json.Marshal(map[string]any{
		"cert": bundle.FullChainPEM,
		"key":  bundle.PrivateKeyPEM,
	})
	eReq, err := http.NewRequestWithContext(ctx, http.MethodPut, base+"/host/ssl_cert", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	eReq.SetBasicAuth(creds.Username, creds.Password)
	eReq.Header.Set("Content-Type", "application/json")
	eResp, err := client.Do(eReq)
	if err != nil {
		return nil, err
	}
	defer eResp.Body.Close()
	if eResp.StatusCode < 200 || eResp.StatusCode >= 300 {
		eBody, _ := io.ReadAll(io.LimitReader(eResp.Body, 512))
		return nil, fmt.Errorf("ESXi SSL Replace HTTP %d: %s", eResp.StatusCode, strings.TrimSpace(string(eBody)))
	}
	return &deploy.DeployResult{
		ObjectName: "esxi-rui-ssl",
		Message:    "VMware ESXi Host-Zertifikat aktualisiert (rhttpproxy/hostd)",
		DeployedAt: time.Now().UTC(),
	}, nil
}
