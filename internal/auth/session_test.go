package auth

import (
	"strings"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/store"
)

func newSessionTestManager(t *testing.T) (*Manager, *store.Repository, *store.User) {
	t.Helper()
	repo, err := store.NewRepository(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	u := &store.User{Username: "op", PasswordHash: "h", GlobalRole: "GlobalSuperAdmin"}
	extra := &store.User{Username: "op2", PasswordHash: "h", GlobalRole: "GlobalSuperAdmin"}
	if err := repo.SaveUser(super, u); err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveUser(super, extra); err != nil {
		t.Fatal(err)
	}
	return NewManager(make([]byte, 32), repo, nil), repo, u
}

func TestSessionRevokedWhenUserChangedDisabledOrDeleted(t *testing.T) {
	m, repo, u := newSessionTestManager(t)
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}

	_, tok, err := m.issueSessionUntil(u, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.VerifyToken(tok); err != nil {
		t.Fatalf("a fresh token must be valid: %v", err)
	}

	cur, _ := repo.GetUserByID(u.ID)
	cur.PasswordHash = "anderes-hash"
	if err := repo.SaveUser(super, cur); err != nil {
		t.Fatal(err)
	}
	if _, err := m.VerifyToken(tok); err == nil {
		t.Fatal("token must be invalid after a password change")
	}

	cur, _ = repo.GetUserByID(u.ID)
	_, tok2, _ := m.issueSessionUntil(cur, 0)
	if _, err := m.VerifyToken(tok2); err != nil {
		t.Fatalf("a newly issued token must be valid: %v", err)
	}
	cur.Disabled = true
	if err := repo.SaveUser(super, cur); err != nil {
		t.Fatal(err)
	}
	if _, err := m.VerifyToken(tok2); err == nil {
		t.Fatal("token of a disabled user must be rejected")
	}

	cur, _ = repo.GetUserByID(u.ID)
	cur.Disabled = false
	_ = repo.SaveUser(super, cur)
	cur, _ = repo.GetUserByID(u.ID)
	_, tok3, _ := m.issueSessionUntil(cur, 0)
	if err := repo.DeleteUser(super, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.VerifyToken(tok3); err == nil {
		t.Fatal("token of a deleted user must be rejected")
	}
}

func TestLogoutRevokesAndRefreshKeepsAbsoluteLimit(t *testing.T) {
	m, _, u := newSessionTestManager(t)

	claims, tok, _ := m.issueSessionUntil(u, 0)
	if claims.ExpiresAt-claims.IssuedAt != int64(SessionIdleTTL/time.Second) {
		t.Fatalf("expected idle TTL %v", SessionIdleTTL)
	}
	if claims.SessionExp-claims.IssuedAt != int64(SessionMaxTTL/time.Second) {
		t.Fatalf("expected absolute limit %v", SessionMaxTTL)
	}

	refreshed, tok2, err := m.ReissueSession(claims)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.SessionExp != claims.SessionExp || refreshed.JTI == claims.JTI {
		t.Fatal("refresh must not extend the absolute limit and must issue a new JTI")
	}

	m.RevokeSession(claims)
	if _, err := m.VerifyToken(tok); err == nil || !strings.Contains(err.Error(), "abgemeldet") {
		t.Fatalf("logged-out token must be rejected: %v", err)
	}
	if _, err := m.VerifyToken(tok2); err != nil {
		t.Fatalf("another token of the same person stays valid: %v", err)
	}

	// Absolute limit: a refresh close to the limit shortens the token to the remainder; after that it ends.
	nearEnd := time.Now().Add(5 * time.Minute).Unix()
	c3, _, _ := m.issueSessionUntil(u, nearEnd)
	if c3.ExpiresAt != nearEnd {
		t.Fatal("token must not exceed the absolute session limit")
	}
	if _, _, err := m.ReissueSession(&SessionClaims{Subject: u.ID, SessionExp: time.Now().Add(-time.Second).Unix()}); err == nil {
		t.Fatal("refresh after the absolute limit must fail")
	}
}
