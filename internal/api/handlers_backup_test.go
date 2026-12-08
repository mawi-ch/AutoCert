package api

import (
	"testing"

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
)

func TestBackupDownload(t *testing.T) {
	e := newRBACEnv(t)
	body := map[string]string{"password": "Backup-Passwort-2026", "current_password": "Passwort-Testbenutzer-1"}
	if code, _ := e.do("tadmin", "POST", "/api/v1/system/backup/download", body); code != 403 {
		t.Errorf("Mandanten-Admin: erwartet 403, erhalten %d", code)
	}
	if code, _ := e.do("super", "POST", "/api/v1/system/backup/download", map[string]string{"password": "kurz", "current_password": "Passwort-Testbenutzer-1"}); code != 400 {
		t.Errorf("kurzes Passwort: erwartet 400, erhalten %d", code)
	}
	if code, _ := e.do("super", "POST", "/api/v1/system/backup/download", map[string]string{"password": "Backup-Passwort-2026", "current_password": "falsch"}); code != 401 {
		t.Errorf("falsches Admin-Passwort: erwartet 401, erhalten %d", code)
	}
	code, file := e.do("super", "POST", "/api/v1/system/backup/download", body)
	if code != 200 {
		t.Fatalf("Download: %d %s", code, file)
	}
	b, err := acrypto.OpenPortableBackup([]byte(file), "Backup-Passwort-2026")
	if err != nil || len(b.State) == 0 || len(b.Audit) == 0 {
		t.Fatalf("Backup nicht lesbar: %v", err)
	}
}
