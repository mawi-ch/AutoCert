package store

import (
	"errors"
	"testing"
)

func TestLastSuperAdminLockoutProtection(t *testing.T) {
	repo, err := NewRepository(nil, "")
	if err != nil {
		t.Fatalf("NewRepository: %v", err)
	}
	super := AccessScope{IsSuperAdmin: true, Actor: "test"}

	admin1 := &User{
		Username:     "admin1",
		PasswordHash: "hash",
		GlobalRole:   "GlobalSuperAdmin",
		Disabled:     false,
	}
	if err := repo.SaveUser(super, admin1); err != nil {
		t.Fatalf("SaveUser admin1: %v", err)
	}

	// Letzten aktiven SuperAdmin löschen -> muss fehlschlagen
	if err := repo.DeleteUser(super, admin1.ID); !errors.Is(err, ErrLastSuperAdmin) {
		t.Fatalf("erwartete ErrLastSuperAdmin beim Löschen, bekam: %v", err)
	}

	// Letzten aktiven SuperAdmin deaktivieren -> muss fehlschlagen
	admin1.Disabled = true
	if err := repo.SaveUser(super, admin1); !errors.Is(err, ErrLastSuperAdmin) {
		t.Fatalf("erwartete ErrLastSuperAdmin beim Deaktivieren, bekam: %v", err)
	}
	admin1.Disabled = false

	// Letzten aktiven SuperAdmin herabstufen -> muss fehlschlagen
	admin1.GlobalRole = "GlobalAuditor"
	if err := repo.SaveUser(super, admin1); !errors.Is(err, ErrLastSuperAdmin) {
		t.Fatalf("erwartete ErrLastSuperAdmin beim Herabstufen, bekam: %v", err)
	}
	admin1.GlobalRole = "GlobalSuperAdmin"

	// Zweiten aktiven SuperAdmin anlegen -> jetzt darf admin1 herabgestuft werden
	admin2 := &User{
		Username:     "admin2",
		PasswordHash: "hash",
		GlobalRole:   "GlobalSuperAdmin",
		Disabled:     false,
	}
	if err := repo.SaveUser(super, admin2); err != nil {
		t.Fatalf("SaveUser admin2: %v", err)
	}
	admin1.GlobalRole = "GlobalAuditor"
	if err := repo.SaveUser(super, admin1); err != nil {
		t.Fatalf("Herabstufen von admin1 mit zweitem SuperAdmin fehlgeschlagen: %v", err)
	}
}
