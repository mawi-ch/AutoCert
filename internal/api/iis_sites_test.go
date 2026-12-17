package api

import (
	"strings"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestListIISSitesThroughAgentJob(t *testing.T) {
	e := newRBACEnv(t)
	scope := store.AccessScope{TenantID: e.tenant.ID, Actor: "test"}
	win := &store.Agent{TenantID: e.tenant.ID, Name: "iis01", Status: "online", OSArch: "windows/amd64"}
	lin := &store.Agent{TenantID: e.tenant.ID, Name: "web01", Status: "online", OSArch: "linux/amd64"}
	for _, a := range []*store.Agent{win, lin} {
		if err := e.plat.Repo.SaveAgent(scope, a); err != nil {
			t.Fatal(err)
		}
	}
	if code, _ := e.do("tauditor", "POST", "/api/v1/agents/"+win.ID+"/iis-sites", nil); code != 403 {
		t.Fatalf("auditor must not trigger agent jobs, got %d", code)
	}
	if code, _ := e.do("tadmin", "POST", "/api/v1/agents/"+lin.ID+"/iis-sites", nil); code != 400 {
		t.Fatalf("linux agent must be refused, got %d", code)
	}

	// Play the agent: pick up the job and answer with the site list.
	go func() {
		for i := 0; i < 50; i++ {
			for _, j := range e.plat.Repo.LeaseAgentJobs(win.ID) {
				_ = e.plat.Repo.CompleteAgentJob(win.ID, j.ID, true, `[{"site":"Shop","port":443,"host":"shop.example.ch","sni":true}]`, nil)
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	code, body := e.do("tadmin", "POST", "/api/v1/agents/"+win.ID+"/iis-sites", nil)
	if code != 200 || !strings.Contains(body, `"site":"Shop"`) || !strings.Contains(body, `"host":"shop.example.ch"`) {
		t.Fatalf("got %d %s", code, body)
	}
}
