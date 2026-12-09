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

	// 1. FortiGate test (import + SSL VPN + admin GUI + VIP)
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

	// 2. FortiMail test
	fm := &FortiMailConnector{}
	fmCfg, _ := json.Marshal(map[string]any{
		"base_url":          mockAppliance.URL,
		"set_default_smtp":  true,
		"insecure_skip_tls": true,
	})
	if _, err := fm.Deploy(context.Background(), bundle, fmCfg, fgCreds); err != nil {
		t.Fatalf("FortiMail Deploy fehlgeschlagen: %v", err)
	}

	// 3. FortiPAM test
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

	// 4. Citrix NetScaler NITRO test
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

func TestProxmoxAndVMwareConnectors(t *testing.T) {
	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusOK)
		if r.URL.Path == "/api/session" {
			_, _ = w.Write([]byte(`"vsphere-sess-123"`))
			return
		}
		_, _ = w.Write([]byte(`{"data":"ok"}`))
	}))
	defer srv.Close()

	bundle := deploy.CertBundle{
		CertName:      "hypervisor-cert",
		CertPEM:       "CERT",
		ChainPEM:      "CHAIN",
		FullChainPEM:  "CERT\nCHAIN",
		PrivateKeyPEM: "KEY",
	}

	pve := &ProxmoxConnector{Kind: "proxmox_ve"}
	pveCfg, _ := json.Marshal(map[string]any{"base_url": srv.URL, "node": "pve01", "insecure_skip_tls": true})
	pveCreds, _ := json.Marshal(map[string]string{"api_token": "root@pam!autocert=uuid"})
	if _, err := pve.Deploy(context.Background(), bundle, pveCfg, pveCreds); err != nil {
		t.Fatalf("Proxmox VE Deploy fehlgeschlagen: %v", err)
	}

	vc := &VMwareConnector{Kind: "vmware_vcenter"}
	vcCfg, _ := json.Marshal(map[string]any{"base_url": srv.URL, "insecure_skip_tls": true})
	vcCreds, _ := json.Marshal(map[string]string{"username": "administrator@vsphere.local", "password": "secret"})
	if _, err := vc.Deploy(context.Background(), bundle, vcCfg, vcCreds); err != nil {
		t.Fatalf("VMware vCenter Deploy fehlgeschlagen: %v", err)
	}

	joined := strings.Join(hits, "\n")
	for _, want := range []string{
		"POST /api2/json/nodes/pve01/certificates/custom",
		"POST /api/session",
		"PUT /api/vcenter/certificate-management/vcenter/tls",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("erwarteter Hypervisor-Aufruf %q fehlte in:\n%s", want, joined)
		}
	}
}

func TestExtendedConnectors(t *testing.T) {
	var hits []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/api/") && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`<response status="success"><result>ok</result></response>`))
		case strings.Contains(r.URL.Path, "/webconsole/APIController"):
			_, _ = w.Write([]byte(`<Response><Status code="200">Success</Status></Response>`))
		default:
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		}
	}))
	defer srv.Close()

	bundle := deploy.CertBundle{
		CertName:      "cert-ext-1",
		CommonName:    "app.example.intern",
		CertPEM:       "CERT",
		ChainPEM:      "CHAIN",
		FullChainPEM:  "CERT\nCHAIN",
		PrivateKeyPEM: "KEY",
	}

	pa := &PaloAltoConnector{}
	paCfg, _ := json.Marshal(map[string]any{"base_url": srv.URL, "cert_name": "autocert", "insecure_skip_tls": true})
	paCreds, _ := json.Marshal(map[string]string{"api_key": "LUFRPT123"})
	if _, err := pa.Deploy(context.Background(), bundle, paCfg, paCreds); err != nil {
		t.Fatalf("PaloAlto Deploy fehlgeschlagen: %v", err)
	}

	kemp := &KempConnector{}
	kempCfg, _ := json.Marshal(map[string]any{"base_url": srv.URL, "cert_name": "autocert", "insecure_skip_tls": true})
	kempCreds, _ := json.Marshal(map[string]string{"username": "bal", "password": "secret"})
	if _, err := kemp.Deploy(context.Background(), bundle, kempCfg, kempCreds); err != nil {
		t.Fatalf("Kemp Deploy fehlgeschlagen: %v", err)
	}

	sophos := &SophosConnector{}
	sophosCfg, _ := json.Marshal(map[string]any{"base_url": srv.URL, "cert_name": "autocert", "insecure_skip_tls": true})
	sophosCreds, _ := json.Marshal(map[string]string{"username": "admin", "password": "secret"})
	if _, err := sophos.Deploy(context.Background(), bundle, sophosCfg, sophosCreds); err != nil {
		t.Fatalf("Sophos Deploy fehlgeschlagen: %v", err)
	}

	f5 := &F5Connector{}
	f5Cfg, _ := json.Marshal(map[string]any{"base_url": srv.URL, "cert_name": "autocert", "insecure_skip_tls": true})
	f5Creds, _ := json.Marshal(map[string]string{"username": "admin", "password": "secret"})
	if _, err := f5.Deploy(context.Background(), bundle, f5Cfg, f5Creds); err != nil {
		t.Fatalf("F5 Deploy fehlgeschlagen: %v", err)
	}

	joined := strings.Join(hits, "\n")
	for _, want := range []string{
		"POST /api/",
		"POST /access/addcert",
		"POST /webconsole/APIController",
		"POST /mgmt/tm/sys/crypto/cert",
		"POST /mgmt/tm/sys/crypto/key",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("erwarteter Appliance-Aufruf %q fehlte in:\n%s", want, joined)
		}
	}
}
