package api

import (
	"strings"
	"testing"
)

func TestAgentInstallScripts(t *testing.T) {
	cert := "-----BEGIN CERTIFICATE-----\r\nQUJD\r\n-----END CERTIFICATE-----\r\n"
	key := "-----BEGIN EC PRIVATE KEY-----\nREVG\n-----END EC PRIVATE KEY-----\n"
	win, linux := agentInstallScripts("web\n01", "https://ac.example:8446", "1111-2222", cert, key, "")
	for name, s := range map[string]string{"windows": win, "linux": linux} {
		for _, want := range []string{"https://ac.example:8446", "1111-2222", "REVG", "QUJD"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s: %q fehlt", name, want)
			}
		}
		if strings.Contains(s, "\r") || strings.Contains(s, "web\n01") {
			t.Errorf("%s: CR oder Zeilenumbruch aus dem Namen im Skript", name)
		}
		// Ohne Kette dient das Client-Zertifikat als ca.crt, damit die Datei nie leer ist.
		if strings.Count(s, "QUJD") != 2 {
			t.Errorf("%s: Zertifikat sollte als agent.crt und ca.crt erscheinen", name)
		}
	}
	if !strings.Contains(win, "--service install") || !strings.Contains(win, `C:\ProgramData\AutoCert`) {
		t.Error("windows: Dienstinstallation oder Pfad fehlt")
	}
	if !strings.Contains(linux, "systemctl enable autocert-agent") || !strings.Contains(linux, "install -d -m 700 /etc/autocert") {
		t.Error("linux: systemd-Einrichtung oder Rechte fehlen")
	}
}
