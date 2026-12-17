package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/audit"
)

func TestAuditArchiveVerify(t *testing.T) {
	dir := t.TempDir()
	kek := bytes.Repeat([]byte{9}, 32)
	keyFile := filepath.Join(dir, "mk")
	_ = os.WriteFile(keyFile, []byte(hex.EncodeToString(kek)+"\n"), 0o600)
	t.Setenv("AUTOCERT_MASTER_KEY_FILE", keyFile)

	l := audit.NewLogger("", "")
	l.SetMACKey(audit.DeriveAuditMACKey(kek))
	for i := 0; i < 6; i++ {
		l.Record("", "a", "127.0.0.1", "x", "r", "1", nil)
	}
	write := func(name string, upTo int64) string {
		f := audit.ArchiveFile{Format: audit.ArchiveFormat, Checkpoint: l.Checkpoint()}
		var err error
		if f.Entries, err = l.Archive(upTo); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(f)
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, b, 0o600)
		return p
	}
	first, second := write("a1.json", 2), write("a2.json", 4)

	if err := auditArchiveVerify([]string{first, second}); err != nil {
		t.Fatalf("valid archives rejected: %v", err)
	}
	if err := auditArchiveVerify([]string{second, first}); err == nil {
		t.Fatal("wrong order accepted")
	}
	raw, _ := os.ReadFile(second)
	_ = os.WriteFile(second, bytes.Replace(raw, []byte(`"actor":"a"`), []byte(`"actor":"b"`), 1), 0o600)
	if err := auditArchiveVerify([]string{first, second}); err == nil {
		t.Fatal("tampered archive accepted")
	}
	t.Setenv("AUTOCERT_MASTER_KEY_FILE", filepath.Join(dir, "missing"))
	if err := auditArchiveVerify([]string{first}); err == nil {
		t.Fatal("missing key must be reported")
	}
}
