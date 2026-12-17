package api

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestAuditArchive(t *testing.T) {
	e := newRBACEnv(t)
	ctx := context.Background()
	backend, err := store.NewSQLiteBackend(ctx, filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	e.plat.Audit.SetMACKey([]byte("audit-mac-key-0123456789"))
	if err := e.plat.Repo.AttachBackend(ctx, backend, "sqlite", e.plat.Audit); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		e.plat.Audit.Record("", "test", "127.0.0.1", "test.event", "x", "1", nil)
	}
	e.plat.Repo.SyncAudit()

	url := "/api/v1/audit/archive?before=" + time.Now().UTC().AddDate(0, 0, 1).Format("2006-01-02")
	if code, _ := e.do("tadmin", "GET", url, nil); code != 403 {
		t.Errorf("tenant admin export: expected 403, got %d", code)
	}
	code, body := e.do("super", "GET", url, nil)
	if code != 200 {
		t.Fatalf("export: %d %s", code, body)
	}
	var file audit.ArchiveFile
	if err := json.Unmarshal([]byte(body), &file); err != nil || len(file.Entries) < 2 || file.Checkpoint != nil {
		t.Fatalf("export file: %v %s", err, body)
	}
	if n := len(e.plat.Audit.All()); n != len(file.Entries)+1 {
		t.Fatalf("export must keep the newest entry: chain %d, export %d", n, len(file.Entries))
	}
	last := file.Entries[len(file.Entries)-1]
	req := map[string]any{"up_to_seq": last.Seq, "entry_hash": last.EntryHash, "current_password": "Passwort-Testbenutzer-1"}
	if code, _ := e.do("super", "POST", "/api/v1/audit/archive", map[string]any{"up_to_seq": last.Seq, "entry_hash": "x", "current_password": "Passwort-Testbenutzer-1"}); code != 400 {
		t.Errorf("wrong hash: expected 400, got %d", code)
	}
	if code, _ := e.do("super", "POST", "/api/v1/audit/archive", map[string]any{"up_to_seq": last.Seq, "entry_hash": last.EntryHash, "current_password": "falsch"}); code != 401 {
		t.Errorf("wrong password: expected 401, got %d", code)
	}
	if code, body := e.do("super", "POST", "/api/v1/audit/archive", req); code != 200 {
		t.Fatalf("archive: %d %s", code, body)
	}
	if code, _ := e.do("super", "POST", "/api/v1/audit/archive", req); code != 400 {
		t.Errorf("second archive of the same range: expected 400, got %d", code)
	}

	// Reload from SQLite: only the newer entries remain, verified against the stored checkpoint.
	repo2, _ := store.NewRepository(e.plat.Vault, "")
	log2 := audit.NewLogger("", "")
	log2.SetMACKey([]byte("audit-mac-key-0123456789"))
	if err := repo2.AttachBackend(ctx, backend, "sqlite", log2); err != nil {
		t.Fatal(err)
	}
	if repo2.AuditIntegrityError() != "" || log2.Checkpoint() == nil || log2.Checkpoint().Seq != last.Seq {
		t.Fatalf("reload: integrity=%q checkpoint=%+v", repo2.AuditIntegrityError(), log2.Checkpoint())
	}
	if all := log2.All(); len(all) == 0 || all[0].Seq != last.Seq+1 || all[len(all)-1].Action != "audit.archived" {
		t.Fatalf("remaining chain: %+v", all)
	}
}
