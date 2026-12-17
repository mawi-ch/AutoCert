package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestAgentInstallScripts(t *testing.T) {
	cert := "-----BEGIN CERTIFICATE-----\r\nQUJD\r\n-----END CERTIFICATE-----\r\n"
	key := "-----BEGIN EC PRIVATE KEY-----\nREVG\n-----END EC PRIVATE KEY-----\n"
	win, linux := agentInstallScriptsForArch("web\n01", "https://ac.example:8446", "1111-2222", "linux/amd64", cert, key, "")
	for name, s := range map[string]string{"windows": win, "linux": linux} {
		for _, want := range []string{"https://ac.example:8446", "1111-2222", "REVG", "QUJD"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s: %q missing", name, want)
			}
		}
		if strings.Contains(s, "\r") || strings.Contains(s, "web\n01") {
			t.Errorf("%s: CR or line break from the name in the script", name)
		}
		// Without a chain the client certificate serves as ca.crt so the file is never empty.
		if strings.Count(s, "QUJD") != 2 {
			t.Errorf("%s: certificate should appear as agent.crt and ca.crt", name)
		}
	}
	if !strings.Contains(win, "--service install") || !strings.Contains(win, `C:\ProgramData\AutoCert`) {
		t.Error("windows: service installation or path missing")
	}
	if !strings.Contains(linux, "systemctl enable autocert-agent") || !strings.Contains(linux, "install -d -m 700 /etc/autocert") {
		t.Error("linux: systemd setup or permissions missing")
	}
}

func TestAgentComposeFile(t *testing.T) {
	cert := "-----BEGIN CERTIFICATE-----\r\nQUJD\r\n-----END CERTIFICATE-----\r\n"
	key := "-----BEGIN EC PRIVATE KEY-----\nREVG\n-----END EC PRIVATE KEY-----\n"
	y := agentComposeFileForArch("relay\n1", "https://ac.example:8446", "1111-2222", "linux/amd64", cert, key, "")
	for _, want := range []string{`AUTOCERT_SERVER_URL: "https://ac.example:8446"`, `AUTOCERT_AGENT_ID: "1111-2222"`,
		`AUTOCERT_AGENT_CONTAINER: "1"`, "      REVG\n", "      -----END EC PRIVATE KEY-----\n", "./autocert-agent-linux-amd64:/autocert-agent:ro"} {
		if !strings.Contains(y, want) {
			t.Errorf("%q missing", want)
		}
	}
	if strings.Contains(y, "\r") || strings.Contains(y, "\t") || strings.Contains(y, "relay\n1") {
		t.Error("CR, tab or line break from the name in the YAML file")
	}
	if strings.Count(y, "QUJD") != 2 {
		t.Error("without a chain the certificate should serve as ca.crt")
	}
}

// The agent checks port 8446 with ca.crt: the server TLS certificate must be in it, otherwise every connection fails.
func TestAgentCAIncludesServerTLSCert(t *testing.T) {
	e := newRBACEnv(t)
	srv := mkCert(t, "ac.example", nil, false, time.Now().Add(24*time.Hour), nil)
	f := filepath.Join(t.TempDir(), "server.crt")
	if err := os.WriteFile(f, []byte(srv.pem), 0o600); err != nil {
		t.Fatal(err)
	}
	e.plat.Cfg.TLSCertFile = f
	code, body := e.do("pki", "POST", "/api/v1/agents", map[string]any{"name": "relay", "os_arch": "linux/amd64", "issuing_ca_id": e.subID})
	if code != 201 {
		t.Fatalf("create agent: %d %s", code, body)
	}
	var out struct {
		Chain   string `json:"mtls_chain_pem"`
		Compose string `json:"docker_compose"`
	}
	_ = json.Unmarshal([]byte(body), &out)
	if !strings.Contains(out.Chain, strings.TrimSpace(srv.pem)) || strings.Count(out.Chain, "BEGIN CERTIFICATE") < 2 {
		t.Errorf("ca.crt without server certificate or tenant chain:\n%s", out.Chain)
	}
	if !strings.Contains(out.Compose, "AUTOCERT_AGENT_CONTAINER") {
		t.Error("docker_compose missing")
	}
}

func TestAgentListShowsStatus(t *testing.T) {
	e := newRBACEnv(t)
	code, body := e.do("pki", "POST", "/api/v1/agents", map[string]any{"name": "web01", "os_arch": "windows/amd64", "issuing_ca_id": e.subID})
	if code != 201 {
		t.Fatalf("create agent: %d %s", code, body)
	}
	var created struct {
		Agent store.Agent `json:"agent"`
	}
	_ = json.Unmarshal([]byte(body), &created)
	super := store.AccessScope{IsSuperAdmin: true}
	ag, _ := e.plat.Repo.GetAgent(super, created.Agent.ID)
	ag.Version = "0.0.1-old"
	_ = e.plat.Repo.SaveAgent(super, ag)
	for range 2 {
		if err := e.plat.Repo.EnqueueAgentJob(super, &store.AgentJob{TenantID: e.tenant.ID, AgentID: ag.ID, JobType: "tls_probe"}); err != nil {
			t.Fatal(err)
		}
	}
	leased := e.plat.Repo.LeaseAgentJobs(ag.ID)
	if len(leased) != 2 || e.plat.Repo.CompleteAgentJob(ag.ID, leased[0].ID, false, "probe failed", nil) != nil {
		t.Fatalf("lease and fail a job: %d", len(leased))
	}

	code, body = e.do("tauditor", "GET", "/api/v1/agents", nil)
	var list []struct {
		ID           string              `json:"id"`
		MTLSNotAfter *time.Time          `json:"mtls_not_after"`
		Jobs         store.AgentJobCount `json:"jobs"`
		Outdated     bool                `json:"outdated"`
	}
	if err := json.Unmarshal([]byte(body), &list); code != 200 || err != nil || len(list) != 1 {
		t.Fatalf("list agents: %d %v %s", code, err, body)
	}
	got := list[0]
	if got.MTLSNotAfter == nil || got.MTLSNotAfter.Before(time.Now().Add(300*24*time.Hour)) || !got.Outdated {
		t.Fatalf("status fields: %+v", got)
	}
	if strings.Contains(body, "enrollment_token_hash") {
		t.Fatal("enrollment token hash leaked")
	}
	if got.Jobs != (store.AgentJobCount{Open: 1, Failed: 1}) {
		t.Fatalf("jobs: %+v", got.Jobs)
	}
}
