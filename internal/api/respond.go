package api

import (
	"encoding/json"
	"net/http"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// fail answers the request with a localized error (language from Accept-Language) and a stable code.
func (p *Platform) fail(w http.ResponseWriter, r *http.Request, status int, key string, args ...any) {
	writeJSON(w, status, map[string]string{"error": i18n.T(i18n.FromRequest(r), key, args...), "code": key})
}

// failErr outputs an error localized: localizable errors (i18n.Error) are translated, foreign errors unchanged.
func (p *Platform) failErr(w http.ResponseWriter, r *http.Request, status int, err error) {
	code := i18n.Key(err)
	if code == "" {
		code = "error"
	}
	writeJSON(w, status, map[string]string{"error": i18n.Message(i18n.FromRequest(r), err), "code": code})
}

// msg returns a localized text for success messages.
func msg(r *http.Request, key string, args ...any) string {
	return i18n.T(i18n.FromRequest(r), key, args...)
}
