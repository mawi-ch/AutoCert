package connectors

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/deploy"
)

// NetScalerConnector verwaltet Zertifikate unterbrechungsfrei auf Citrix NetScaler / ADC Appliances
// über die offizielle NITRO v1 REST-API (inkl. /nsconfig/ssl Upload, sslcertkey?action=update & nsconfig save).
type NetScalerConnector struct{}

type netScalerConfig struct {
	BaseURL         string `json:"base_url"`     // z. B. https://adc01.intern.lan
	CertKeyName     string `json:"certkey_name"` // Bestehender SSL-CertKey-Name auf den vServern (z. B. wildcard_kunde_ch)
	SaveConfig      bool   `json:"save_config"`
	InsecureSkipTLS bool   `json:"insecure_skip_tls"`
}

type netScalerCreds struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (n *NetScalerConnector) Type() string { return "netscaler" }

func (n *NetScalerConnector) ValidateConfig(raw json.RawMessage) error {
	var cfg netScalerConfig
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg.BaseURL == "" || cfg.CertKeyName == "" {
		return errors.New("netscaler erfordert base_url und certkey_name")
	}
	return nil
}

func (n *NetScalerConnector) Deploy(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage, rawCreds json.RawMessage) (*deploy.DeployResult, error) {
	var cfg netScalerConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return nil, err
	}
	var creds netScalerCreds
	if err := json.Unmarshal(rawCreds, &creds); err != nil || creds.Username == "" || creds.Password == "" {
		return nil, errors.New("netscaler erfordert NITRO username und password")
	}

	client := newApplianceHTTPClient(cfg.InsecureSkipTLS)
	base := strings.TrimRight(cfg.BaseURL, "/")
	ts := time.Now().UTC().Format("20060102150405")
	certFileName := fmt.Sprintf("%s_%s.crt", cfg.CertKeyName, ts)
	keyFileName := fmt.Sprintf("%s_%s.key", cfg.CertKeyName, ts)

	// 1. Zertifikatskette & Private Key nach /nsconfig/ssl hochladen
	if err := nitroUploadSystemFile(ctx, client, base, creds, certFileName, []byte(bundle.FullChainPEM)); err != nil {
		return nil, fmt.Errorf("netscaler systemfile cert upload fehlgeschlagen: %w", err)
	}
	if err := nitroUploadSystemFile(ctx, client, base, creds, keyFileName, []byte(bundle.PrivateKeyPEM)); err != nil {
		return nil, fmt.Errorf("netscaler systemfile key upload fehlgeschlagen: %w", err)
	}

	// 2. Bestehendes sslcertkey-Objekt per action=update aktualisieren (alle vServer-Bindings bleiben aktiv!)
	updatePayload, _ := json.Marshal(map[string]any{
		"sslcertkey": map[string]any{
			"certkey":       cfg.CertKeyName,
			"cert":          "/nsconfig/ssl/" + certFileName,
			"key":           "/nsconfig/ssl/" + keyFileName,
			"nodomaincheck": true,
		},
	})
	updateURL := base + "/nitro/v1/config/sslcertkey?action=update"
	if err := doNitroRequest(ctx, client, http.MethodPost, updateURL, creds, "application/vnd.com.citrix.netscaler.sslcertkey+json", updatePayload); err != nil {
		// Falls CertKey noch gar nicht existiert: erstmalig anlegen
		createURL := base + "/nitro/v1/config/sslcertkey"
		createPayload, _ := json.Marshal(map[string]any{
			"sslcertkey": map[string]any{
				"certkey": cfg.CertKeyName,
				"cert":    "/nsconfig/ssl/" + certFileName,
				"key":     "/nsconfig/ssl/" + keyFileName,
			},
		})
		if createErr := doNitroRequest(ctx, client, http.MethodPost, createURL, creds, "application/vnd.com.citrix.netscaler.sslcertkey+json", createPayload); createErr != nil {
			return nil, fmt.Errorf("netscaler sslcertkey update/create fehlgeschlagen: %w", err)
		}
	}

	// 3. Running Config persistent speichern (save ns config)
	if cfg.SaveConfig {
		savePayload := []byte(`{"nsconfig":{}}`)
		saveURL := base + "/nitro/v1/config/nsconfig?action=save"
		if err := doNitroRequest(ctx, client, http.MethodPost, saveURL, creds, "application/vnd.com.citrix.netscaler.nsconfig+json", savePayload); err != nil {
			return nil, fmt.Errorf("netscaler save config fehlgeschlagen: %w", err)
		}
	}

	return &deploy.DeployResult{
		ObjectName: cfg.CertKeyName,
		Message:    fmt.Sprintf("Citrix NetScaler CertKey %q unterbrechungsfrei aktualisiert (%s)", cfg.CertKeyName, certFileName),
		DeployedAt: time.Now().UTC(),
	}, nil
}

func nitroUploadSystemFile(ctx context.Context, client *http.Client, base string, creds netScalerCreds, filename string, content []byte) error {
	payload, _ := json.Marshal(map[string]any{
		"systemfile": map[string]any{
			"filename":     filename,
			"filelocation": "/nsconfig/ssl",
			"filecontent":  base64.StdEncoding.EncodeToString(content),
			"fileencoding": "BASE64",
		},
	})
	return doNitroRequest(ctx, client, http.MethodPost, base+"/nitro/v1/config/systemfile", creds, "application/vnd.com.citrix.netscaler.systemfile+json", payload)
}

func doNitroRequest(ctx context.Context, client *http.Client, method, targetURL string, creds netScalerCreds, contentType string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-NITRO-USER", creds.Username)
	req.Header.Set("X-NITRO-PASS", creds.Password)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("NITRO HTTP %d: %s", resp.StatusCode, string(respBytes))
	}
	return nil
}
