package api

import (
	"strings"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/agentrelease"
)

func TestRBACAgentUpdates(t *testing.T) {
	e := newRBACEnv(t)
	e.plat.AgentReleases = agentrelease.New(t.TempDir(), "1.2.3", "") // no key: nothing can be fetched or imported

	for role, want := range map[string]int{"super": 200, "gauditor": 403, "tadmin": 403, "pki": 403, "deploy": 403, "tauditor": 403} {
		if code, _ := e.do(role, "GET", "/api/v1/system/agent-release", nil); code != want {
			t.Errorf("GET agent-release as %s: expected %d, got %d", role, want, code)
		}
	}
	if code, _ := e.do("tadmin", "POST", "/api/v1/system/agent-release/fetch", nil); code != 403 {
		t.Errorf("tenant admin must not fetch agent releases, got %d", code)
	}
	if code, body := e.do("super", "POST", "/api/v1/system/agent-release/fetch", nil); code != 502 || !strings.Contains(body, "Schlüssel") {
		t.Errorf("fetch without release key must fail before any download, got %d: %s", code, body)
	}

	for role, want := range map[string]int{"super": 200, "tadmin": 200, "pki": 200, "deploy": 403, "tauditor": 403, "gauditor": 403} {
		if code, _ := e.do(role, "POST", "/api/v1/agents/update-all", nil); code != want {
			t.Errorf("update-all as %s: expected %d, got %d", role, want, code)
		}
	}

	window := map[string]any{"policy": "window", "window_start": "23:00", "window_hours": 3}
	for role, want := range map[string]int{"tadmin": 200, "pki": 200, "deploy": 403, "tauditor": 403, "gauditor": 403} {
		if code, _ := e.do(role, "PUT", "/api/v1/agent-updates", window); code != want {
			t.Errorf("PUT agent-updates as %s: expected %d, got %d", role, want, code)
		}
	}
	if code, _ := e.do("tadmin", "PUT", "/api/v1/agent-updates", map[string]any{"policy": "window", "window_start": "25:00", "window_hours": 3}); code != 400 {
		t.Errorf("invalid window start must be rejected, got %d", code)
	}
	code, body := e.do("tauditor", "GET", "/api/v1/agent-updates", nil)
	if code != 200 || !strings.Contains(body, `"policy":"window"`) || !strings.Contains(body, `"window_start":"23:00"`) {
		t.Errorf("auditor reads the policy: %d %s", code, body)
	}
}
