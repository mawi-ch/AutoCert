// Package sshutil validates input that is passed to ssh/scp or embedded in remote scripts
// (protection against argument and command injection through manipulated target configurations).
package sshutil

import (
	"errors"
	"net"
	"regexp"
	"strings"
)

var (
	userRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\-]{0,63}$`)
	hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$`)
	pathRe = regexp.MustCompile(`^[A-Za-z0-9_./@:+,\-]{1,512}$`)

	remoteCmdAllowed = []*regexp.Regexp{
		regexp.MustCompile(`^(sudo )?nginx -t( -c [A-Za-z0-9_/][A-Za-z0-9_./\-]*)?$`),
		regexp.MustCompile(`^(sudo )?nginx -s reload$`),
		regexp.MustCompile(`^(sudo )?(apachectl|apache2ctl|httpd) (configtest|-t|graceful)$`),
		regexp.MustCompile(`^(sudo )?haproxy -c -f [A-Za-z0-9_/][A-Za-z0-9_./\-]*$`),
		regexp.MustCompile(`^(sudo )?systemctl (reload|restart|reload-or-restart) [A-Za-z0-9][A-Za-z0-9@._-]*(\.service)?$`),
		regexp.MustCompile(`^(sudo )?service [A-Za-z0-9][A-Za-z0-9@._-]* (reload|restart)$`),
	}
)

// ValidateTarget checks user, host and port of an SSH target.
func ValidateTarget(user, host string, port int) error {
	if !userRe.MatchString(user) {
		return errors.New("invalid SSH user name")
	}
	if net.ParseIP(host) == nil && !hostRe.MatchString(host) {
		return errors.New("invalid SSH host")
	}
	if port < 1 || port > 65535 {
		return errors.New("invalid SSH port")
	}
	return nil
}

// ValidatePath only allows simple path characters (no shell metacharacters, spaces or a leading '-').
func ValidatePath(p string) error {
	if p == "" || !pathRe.MatchString(p) || p[0] == '-' {
		return errors.New("invalid remote path")
	}
	return nil
}

// ValidateRemoteCommand enforces a strict allowlist of config test and reload commands
// for remote SSH targets, preventing shell metacharacter / command injection.
func ValidateRemoteCommand(cmd string) error {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return errors.New("empty remote command")
	}
	if cmd == "sudo systemctl reload apache2 || sudo systemctl reload httpd" ||
		cmd == "systemctl reload apache2 || systemctl reload httpd" {
		return nil
	}
	for _, re := range remoteCmdAllowed {
		if re.MatchString(cmd) {
			return nil
		}
	}
	return errors.New("remote test/reload command is not in the allowed command list")
}
