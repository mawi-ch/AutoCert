package agent

import "testing"

func TestParseReloadCommand(t *testing.T) {
	for _, c := range []string{"systemctl reload nginx", "systemctl restart apache2.service", "nginx -s reload"} {
		if _, err := parseReloadCommand(c); err != nil {
			t.Errorf("%q abgelehnt: %v", c, err)
		}
	}
	for _, c := range []string{"systemctl reload nginx; rm -rf /", "sh -c id", "curl http://x | sh", "systemctl reload $(id)", "systemctl reload -evil", "nginx -t -c -evil"} {
		if _, err := parseReloadCommand(c); err == nil {
			t.Errorf("%q akzeptiert", c)
		}
	}
	t.Setenv("AUTOCERT_AGENT_ALLOWED_RELOAD", "/usr/local/bin/my-reload.sh ; other")
	if _, err := parseReloadCommand("/usr/local/bin/my-reload.sh"); err != nil {
		t.Errorf("lokal freigegebenes Kommando abgelehnt: %v", err)
	}
}
