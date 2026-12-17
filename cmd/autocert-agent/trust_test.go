package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestRefreshTrustBundle(t *testing.T) {
	var bundle string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/agent/v1/a1/trust" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"ca_pem": bundle})
	}))
	defer srv.Close()
	bundle = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))

	caFile := filepath.Join(t.TempDir(), "ca.crt")
	_ = os.WriteFile(caFile, []byte("old"), 0o644)
	cfg := agentRunConfig{serverURL: srv.URL, agentID: "a1", caFile: caFile, mtls: &agentMTLSState{}}
	if err := refreshTrustBundle(context.Background(), srv.Client(), cfg); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(caFile); string(got) != bundle || cfg.mtls.rootCAs == nil {
		t.Fatal("ca.crt not updated")
	}

	bundle = "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n"
	if err := refreshTrustBundle(context.Background(), srv.Client(), cfg); err == nil {
		t.Fatal("bundle without certificate accepted")
	}

	// Without ca.crt the agent uses the system roots: nothing is fetched or changed.
	cfg.caFile, cfg.mtls = "", &agentMTLSState{}
	if err := refreshTrustBundle(context.Background(), srv.Client(), cfg); err != nil || cfg.mtls.rootCAs != nil {
		t.Fatal("system roots replaced")
	}
}
