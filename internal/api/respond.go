package api

import (
	"encoding/json"
	"net/http"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// fail beantwortet die Anfrage mit einem lokalisierten Fehler (Sprache aus Accept-Language) und stabilem Code.
func (p *Platform) fail(w http.ResponseWriter, r *http.Request, status int, key string, args ...any) {
	writeJSON(w, status, map[string]string{"error": i18n.T(i18n.FromRequest(r), key, args...), "code": key})
}

// failErr gibt einen Fehler lokalisiert aus: lokalisierbare Fehler (i18n.Error) werden übersetzt, fremde Fehler unverändert.
func (p *Platform) failErr(w http.ResponseWriter, r *http.Request, status int, err error) {
	code := i18n.Key(err)
	if code == "" {
		code = "error"
	}
	writeJSON(w, status, map[string]string{"error": i18n.Message(i18n.FromRequest(r), err), "code": code})
}

// msg liefert einen lokalisierten Text für Erfolgsmeldungen.
func msg(r *http.Request, key string, args ...any) string {
	return i18n.T(i18n.FromRequest(r), key, args...)
}
