// Package sshutil validiert Eingaben, die an ssh/scp übergeben oder in Remote-Skripte eingebettet werden
// (Schutz vor Argument- und Kommando-Injection durch manipulierte Zielkonfigurationen).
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

// ValidateTarget prüft Benutzer, Host und Port eines SSH-Ziels.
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

// ValidatePath erlaubt nur einfache Pfadzeichen (keine Shell-Metazeichen, Leerzeichen oder führendes '-').
func ValidatePath(p string) error {
	if !pathRe.MatchString(p) || p[0] == '-' {
		return errors.New("ungültiger Remote-Pfad")
	}
	return nil
}
