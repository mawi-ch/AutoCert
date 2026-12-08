package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/version"
)

// handleBackupDownload liefert ein mit Passwort verschlüsseltes Komplett-Backup (Zustand, Audit-Kette, Master-Key)
// als eine Datei. Nur Superadmins, nur nach erneuter Passworteingabe; wiederhergestellt wird offline per CLI.
func (p *Platform) handleBackupDownload(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if claims.GlobalRole != "GlobalSuperAdmin" {
		p.fail(w, r, http.StatusForbidden, "msg.api.settings_superadmin_only")
		return
	}
	var req struct {
		Password        string `json:"password"`
		CurrentPassword string `json:"current_password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	if len(req.Password) < 12 {
		p.fail(w, r, http.StatusBadRequest, "msg.api.backup_password_short")
		return
	}
	if err := acrypto.ValidatePassword(req.Password, ""); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil {
		p.fail(w, r, http.StatusNotFound, "msg.api.user_not_found")
		return
	}
	if !p.verifyCurrentPassword(w, r, claims, u, req.CurrentPassword, "backup.download_failed", "msg.api.current_password_wrong") {
		return
	}
	state, err := p.Repo.ExportSnapshot()
	if err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	auditJSON, err := json.Marshal(p.Audit.All())
	if err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	file, err := p.Vault.SealPortableBackup(state, auditJSON, version.Version, req.Password)
	if err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Audit.Record("", claims.Username, r.RemoteAddr, "backup.downloaded", "backup", "", map[string]int{"bytes": len(file)})
	p.Repo.SyncAudit()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="autocert-backup-%s.acbk"`, time.Now().UTC().Format("20060102-150405")))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(file)
}
