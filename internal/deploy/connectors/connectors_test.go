package connectors

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/deploy"
)

func TestFortiGateFortiMailFortiPAMAndNetScalerConnectors(t *testing.T) {
	var hitPaths []string
	mockAppliance := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitPaths = append(hitPaths, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"success","errorcode":0}`))
	}))
	defer mockAppliance.Close()

	bundle := deploy.CertBundle{
		CertID:        "c1",
		CertName:      "Wildcard Corp",
		CommonName:    "*.corp.ch",
		FullChainPEM:  "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
		PrivateKeyPEM: "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n",
	}

	// 1. FortiGate Test (Import + SSL-VPN + Admin-GUI + VIP)
	fg := &FortiGateConnector{}
	fgCfg, _ := json.Marshal(map[string]any{
		"base_url":          mockAppliance.URL,
		"vdom":              "root",
		"bind_sslvpn":       true,
		"bind_admin_gui":    true,
		"bind_vip_names":    []string{"vip-exchange"},
		"insecure_skip_tls": true,
	})
	fgCreds, _ := json.Marshal(map[string]string{"api_token": "fg-secret-token"})
	if _, err := fg.Deploy(context.Background(), bundle, fgCfg, fgCreds); err != nil {
		t.Fatalf("FortiGate Deploy fehlgeschlagen: %v", err)
	}

	// 2. FortiMail Test
	fm := &FortiMailConnector{}
	fmCfg, _ := json.Marshal(map[string]any{
		"base_url":          mockAppliance.URL,
		"set_default_smtp":  true,
		"insecure_skip_tls": true,
	})
	if _, err := fm.Deploy(context.Background(), bundle, fmCfg, fgCreds); err != nil {
		t.Fatalf("FortiMail Deploy fehlgeschlagen: %v", err)
	}

	// 3. FortiPAM Test
	fp := &FortiPAMConnector{}
	fpCfg, _ := json.Marshal(map[string]any{
		"base_url":          mockAppliance.URL,
		"bind_admin_gui":    true,
		"bind_pam_gateway":  true,
		"insecure_skip_tls": true,
	})
	if _, err := fp.Deploy(context.Background(), bundle, fpCfg, fgCreds); err != nil {
		t.Fatalf("FortiPAM Deploy fehlgeschlagen: %v", err)
	}

	// 4. Citrix NetScaler NITRO Test
	ns := &NetScalerConnector{}
	nsCfg, _ := json.Marshal(map[string]any{
		"base_url":          mockAppliance.URL,
		"certkey_name":      "wildcard_corp_ch",
		"save_config":       true,
		"insecure_skip_tls": true,
	})
	nsCreds, _ := json.Marshal(map[string]string{"username": "nsroot", "password": "secret"})
	if _, err := ns.Deploy(context.Background(), bundle, nsCfg, nsCreds); err != nil {
		t.Fatalf("Citrix NetScaler Deploy fehlgeschlagen: %v", err)
	}

	joined := strings.Join(hitPaths, "\n")
	for _, mustContain := range []string{
		"POST /api/v2/monitor/vpn-certificate/local/import",
		"PUT /api/v2/cmdb/vpn.ssl/settings",
		"PUT /api/v1/SysCertificateSetting",
		"PUT /api/v2/cmdb/ztna/web-portal",
		"POST /nitro/v1/config/systemfile",
		"POST /nitro/v1/config/sslcertkey",
		"POST /nitro/v1/config/nsconfig",
	} {
		if !strings.Contains(joined, mustContain) {
			t.Fatalf("erwarteter API-Aufruf %q fehlte in:\n%s", mustContain, joined)
		}
	}
}
