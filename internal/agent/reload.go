package agent

import (
	"errors"
	"os"
	"regexp"
	"strings"
)

// Erlaubte Reload-Kommandos: bekannte, harmlose Muster. Weitere exakte Kommandos kann der Betreiber lokal am Agenten
// über AUTOCERT_AGENT_ALLOWED_RELOAD (durch ';' getrennt) freigeben – der Server allein kann dem Agenten keine
// beliebigen Befehle (die als privilegierter Benutzer laufen) mehr unterschieben.
var reloadAllowed = []*regexp.Regexp{
	regexp.MustCompile(`^systemctl (reload|restart|reload-or-restart) [A-Za-z0-9@._-]+(\.service)?$`),
	regexp.MustCompile(`^service [A-Za-z0-9@._-]+ (reload|restart)$`),
	regexp.MustCompile(`^nginx -s reload$`),
	regexp.MustCompile(`^apachectl graceful$`),
}

// parseReloadCommand prüft das Kommando gegen die Allowlist und liefert die Argumente für exec ohne Shell.
func parseReloadCommand(cmd string) ([]string, error) {
	cmd = strings.TrimSpace(cmd)
	allowed := false
	for _, re := range reloadAllowed {
		if re.MatchString(cmd) {
			allowed = true
			break
		}
	}
	if !allowed {
		for _, c := range strings.Split(os.Getenv("AUTOCERT_AGENT_ALLOWED_RELOAD"), ";") {
			if c = strings.TrimSpace(c); c != "" && c == cmd {
				allowed = true
				break
			}
		}
	}
	if !allowed {
		return nil, errors.New("reload_command ist nicht freigegeben (Allowlist bzw. AUTOCERT_AGENT_ALLOWED_RELOAD am Agenten)")
	}
	return strings.Fields(cmd), nil
}
