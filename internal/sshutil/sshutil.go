// Package sshutil validates input that is passed to ssh/scp or embedded in remote scripts
// (protection against argument and command injection through manipulated target configurations).
package sshutil

import (
	"errors"
	"net"
	"regexp"
)

var (
	userRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\-]{0,63}$`)
	hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$`)
	pathRe = regexp.MustCompile(`^[A-Za-z0-9_./@:+,\-]{1,512}$`)
)

// ValidateTarget checks user, host and port of an SSH target.
func ValidateTarget(user, host string, port int) error {
	if !userRe.MatchString(user) {
		return errors.New("ungültiger SSH-Benutzername")
	}
	if net.ParseIP(host) == nil && !hostRe.MatchString(host) {
		return errors.New("ungültiger SSH-Host")
	}
	if port < 1 || port > 65535 {
		return errors.New("ungültiger SSH-Port")
	}
	return nil
}

// ValidatePath only allows simple path characters (no shell metacharacters, spaces or a leading '-').
func ValidatePath(p string) error {
	if !pathRe.MatchString(p) || p[0] == '-' {
		return errors.New("ungültiger Remote-Pfad")
	}
	return nil
}
