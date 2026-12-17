package store

import (
	"context"
	"path/filepath"
	"strconv"
	"testing"
)

func TestCertEventsFollowLineageAndRetention(t *testing.T) {
	ctx := context.Background()
	sq, err := NewSQLiteBackend(ctx, filepath.Join(t.TempDir(), "ev.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sq.Close()
	repo, tn, scope := newJobTestRepo(t)
	repo.events = sq

	repo.state.Certificates["c1"] = &Certificate{ID: "c1", TenantID: tn.ID}
	repo.state.Certificates["c2"] = &Certificate{ID: "c2", TenantID: tn.ID, ReplacesCertID: "c1"}
	repo.RecordCertEvent(tn.ID, "c1", "issued", nil)
	repo.RecordCertEvent(tn.ID, "c2", "renewed", map[string]string{"serial": "02"})

	got, err := repo.ListCertEvents(ctx, scope, "c1", 0)
	if err != nil || len(got) != 2 || got[0].Code != "renewed" || got[0].CertID != "c2" || got[1].Code != "issued" {
		t.Fatalf("the timeline of c1 must include its renewal c2, newest first: %+v %v", got, err)
	}

	for i := 0; i < certEventsPerLineage+5; i++ {
		repo.RecordCertEvent(tn.ID, "c2", "step", map[string]string{"n": strconv.Itoa(i)})
	}
	got, _ = sq.ListCertEvents(ctx, tn.ID, "c1", 10_000)
	if len(got) != certEventsPerLineage || got[0].Args["n"] != strconv.Itoa(certEventsPerLineage+4) {
		t.Fatalf("expected the newest %d events, got %d (newest %v)", certEventsPerLineage, len(got), got[0].Args)
	}

	other := AccessScope{TenantID: "other-tenant", Actor: "test"}
	if _, err := repo.ListCertEvents(ctx, other, "c1", 0); err == nil {
		t.Fatal("another tenant must not read the timeline")
	}
}
