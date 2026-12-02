package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func apiError(t *testing.T, e *rbacEnv, role, method, path, lang string) (int, map[string]string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader("{}"))
	req.RemoteAddr = "10.0.0.7:4444"
	if role != "" {
		req.Header.Set("Authorization", "Bearer "+e.tokens[role])
	}
	req.Header.Set("X-Tenant-ID", e.tenant.ID)
	if lang != "" {
		req.Header.Set("Accept-Language", lang)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var body map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body
}

func TestAPIErrorsFollowAcceptLanguage(t *testing.T) {
	e := newRBACEnv(t)

	// 1) fehlendes Token (Middleware)
	code, de := apiError(t, e, "", "GET", "/api/v1/certificates", "")
	_, en := apiError(t, e, "", "GET", "/api/v1/certificates", "en-US,en;q=0.9,de;q=0.8")
	if code != http.StatusUnauthorized || de["error"] != "Bearer-Token erforderlich" || en["error"] != "Bearer token required" {
		t.Errorf("Token-Meldung: %d de=%q en=%q", code, de["error"], en["error"])
	}
	if de["code"] != "msg.api.token_required" || en["code"] != de["code"] {
		t.Errorf("der Fehlercode muss sprachunabhängig stabil sein: %q / %q", de["code"], en["code"])
	}

	// 2) RBAC-Verweigerung (Handler)
	_, de = apiError(t, e, "tauditor", "POST", "/api/v1/certificates/"+e.certID+"/export", "de")
	_, en = apiError(t, e, "tauditor", "POST", "/api/v1/certificates/"+e.certID+"/export", "en")
	if de["error"] == en["error"] || en["error"] == "" {
		t.Errorf("Export-Verweigerung muss je Sprache unterschiedlich sein: %q / %q", de["error"], en["error"])
	}

	// 3) Fehler aus der Datenhaltung (lokalisierbarer Fehler aus dem Store)
	_, de = apiError(t, e, "super", "PUT", "/api/v1/users/does-not-exist", "de")
	_, en = apiError(t, e, "super", "PUT", "/api/v1/users/does-not-exist", "en")
	if de["error"] != "Benutzer nicht gefunden" || en["error"] != "User not found" {
		t.Errorf("Store-Fehler: de=%q en=%q", de["error"], en["error"])
	}
	if en["code"] != "msg.store.user_not_found" {
		t.Errorf("Code des Store-Fehlers: %q", en["code"])
	}
}
