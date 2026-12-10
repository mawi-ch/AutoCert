package agent

import (
	"errors"
	"os"
	"regexp"
	"strings"
)

// Allowed reload commands: known, harmless patterns. The operator can allow further exact commands locally on the agent
// via AUTOCERT_AGENT_ALLOWED_RELOAD (separated by ';') – the server alone can no longer slip arbitrary
// commands (which run as a privileged user) to the agent.
var reloadAllowed = []*regexp.Regexp{
	regexp.MustCompile(`^systemctl (reload|restart|reload-or-restart) [A-Za-z0-9][A-Za-z0-9@._-]*(\.service)?$`),
	regexp.MustCompile(`^service [A-Za-z0-9][A-Za-z0-9@._-]* (reload|restart)$`),
	regexp.MustCompile(`^nginx -s reload$`),
	regexp.MustCompile(`^apachectl graceful$`),
}

// parseReloadCommand checks the command against the allowlist and returns the arguments for exec without a shell.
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
		return nil, errors.New("reload_command is not allowed (allowlist or AUTOCERT_AGENT_ALLOWED_RELOAD on the agent)")
	}
	return strings.Fields(cmd), nil
}
