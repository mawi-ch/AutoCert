package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPruneBackups(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "autocert_backup_old.enc")
	fresh := filepath.Join(dir, "autocert_backup_new.enc")
	other := filepath.Join(dir, "notes.txt")
	for _, f := range []string{old, fresh, other} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-40 * 24 * time.Hour)
	_ = os.Chtimes(old, past, past)
	_ = os.Chtimes(other, past, past)
	if n := pruneBackups(dir, 30, time.Now()); n != 1 {
		t.Fatalf("expected 1 deleted, %d", n)
	}
	if _, err := os.Stat(old); err == nil {
		t.Fatal("old backup still present")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("a foreign file must not be deleted")
	}
}
