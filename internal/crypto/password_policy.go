package crypto

import (
	"strings"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

var commonPasswords = map[string]bool{
	"passwort123": true, "password123": true, "1234567890": true, "qwertzuiop": true, "qwertyuiop": true,
	"administrator": true, "willkommen1": true, "welcome123": true, "changeme123": true, "letmein1234": true,
	"passwort1234": true, "password1234": true, "autocert123": true, "autocert1234": true,
}

// ValidatePassword prüft neue Passwörter: Mindestlänge 10, nicht aus Wiederholungen bestehend, weder Benutzername
// noch Teil davon, und nicht in einer kleinen Liste häufiger Passwörter.
func ValidatePassword(password, username string) error {
	if len(password) < 10 {
		return i18n.New("msg.api.password_too_short")
	}
	lower := strings.ToLower(password)
	if u := strings.ToLower(strings.TrimSpace(username)); len(u) >= 3 && strings.Contains(lower, u) {
		return i18n.New("msg.auth.password_weak")
	}
	if commonPasswords[lower] {
		return i18n.New("msg.auth.password_weak")
	}
	distinct := map[rune]bool{}
	for _, r := range lower {
		distinct[r] = true
	}
	if len(distinct) < 5 {
		return i18n.New("msg.auth.password_weak")
	}
	return nil
}
