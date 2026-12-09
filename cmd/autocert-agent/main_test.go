package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/deploy"
	"github.com/mawi-ch/AutoCert/internal/deploy/connectors"
	"github.com/mawi-ch/AutoCert/internal/netguard"
)

const relayModule = `{"schema": 1, "kind": "target", "id": "test.relay", "version": "1.0.0", "name": "Relay", "publisher": "Test",
  "config_fields": [{"key": "base_url", "label": {"en": "Address"}}, {"key": "insecure_skip_tls", "label": {"en": "TLS"}, "type": "checkbox"}],
  "fields": [{"key": "token", "label": {"en": "Token"}, "secret": true}],
  "actions": {"deploy": [{"name": "upload", "method": "PUT", "path": "/cert/{{cert.name|url}}",
    "headers": {"Authorization": "Bearer {{cred.token|raw}}"}, "body": "{\"pem\":{{cert.fullchain|json}}}"}]}}`

// A site-relay agent runs a module job with the module.json sent along by the server.
func TestRelayRunsModuleJob(t *testing.T) {
	netguard.AllowLoopbackForTesting(t)
	var got string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = r.Method + " " + r.URL.Path + " " + r.Header.Get("Authorization") + " " + string(b)
	}))
	defer srv.Close()

	conn, err := relayConnector(connectors.RelayMap(), "module:test.relay", []byte(relayModule))
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(map[string]any{"base_url": srv.URL, "insecure_skip_tls": true})
	if _, err := conn.Deploy(context.Background(), deploy.CertBundle{CertName: "web", FullChainPEM: "PEM"}, cfg, []byte(`{"token":"t0k"}`)); err != nil {
		t.Fatal(err)
	}
	if want := `PUT /cert/web Bearer t0k {"pem":"PEM"}`; got != want {
		t.Errorf("request %q, want %q", got, want)
	}

	if _, err := relayConnector(connectors.RelayMap(), "module:other.module", []byte(relayModule)); err == nil {
		t.Error("module that does not match the connector type accepted")
	}
	if _, err := relayConnector(connectors.RelayMap(), "module:test.relay", []byte(`{"schema": 1}`)); err == nil {
		t.Error("invalid module accepted")
	}
	if _, err := relayConnector(connectors.RelayMap(), "nope", nil); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Errorf("unknown type: %v", err)
	}
	// Every built-in connector is available on the agent as well.
	for _, c := range connectors.Builtin() {
		if _, err := relayConnector(connectors.RelayMap(), c.Type(), nil); err != nil {
			t.Errorf("%s: %v", c.Type(), err)
		}
	}
}
