package applog

import (
	"log"
	"testing"
)

func TestBufferIngestFilterRedactAndRing(t *testing.T) {
	buf := New(3)
	logger := log.New(buf.Writer(), "", log.LstdFlags)

	logger.Printf("[Scheduler] run #1 completed cleanly")
	logger.Printf("[Revocation] retry needed for token=supersecret123 Bearer abcdefghijklmnop")
	logger.Printf("[TLS] certificate load failed: permission denied")
	logger.Printf("[SQLite WAL] connected cleanly")

	entries, comps, total := buf.List("", "", "", 10)
	if total != 3 || len(entries) != 3 {
		t.Fatalf("expected ring buffer capacity 3, got total=%d len=%d", total, len(entries))
	}
	// Newest first; entry #1 was evicted
	if entries[0].Component != "SQLite WAL" || entries[0].Level != "info" {
		t.Fatalf("unexpected newest entry: %+v", entries[0])
	}
	if entries[1].Component != "TLS" || entries[1].Level != "error" {
		t.Fatalf("unexpected error entry: %+v", entries[1])
	}
	if entries[2].Component != "Revocation" || entries[2].Level != "warn" {
		t.Fatalf("unexpected warn entry: %+v", entries[2])
	}
	if entries[2].Message != "retry needed for token=[REDACTED] Bearer [REDACTED]" {
		t.Fatalf("secret redaction failed: %q", entries[2].Message)
	}
	if len(comps) != 3 {
		t.Fatalf("expected 3 unique components, got %v", comps)
	}

	errs, _, _ := buf.List("error", "", "", 10)
	if len(errs) != 1 || errs[0].Component != "TLS" {
		t.Fatalf("level filter failed: %+v", errs)
	}
	search, _, _ := buf.List("", "", "permission", 10)
	if len(search) != 1 || search[0].Component != "TLS" {
		t.Fatalf("query filter failed: %+v", search)
	}

	buf.Clear()
	after, _, totalAfter := buf.List("", "", "", 10)
	if totalAfter != 0 || len(after) != 0 {
		t.Fatalf("expected empty buffer after Clear, got %d", totalAfter)
	}
	logger.Printf("[Audit] seq check")
	latest, _, _ := buf.List("", "", "", 1)
	rec := latest[0]
	if rec.Seq <= entries[0].Seq {
		t.Fatalf("expected monotonic seq after Clear: got %d <= %d", rec.Seq, entries[0].Seq)
	}
}
