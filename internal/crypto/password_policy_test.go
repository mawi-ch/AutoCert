package crypto

import "testing"

func TestValidatePassword(t *testing.T) {
	bad := []string{"short", "password123", "aaaaaaaaaaaa", "xxalicexxyy9"}
	for _, p := range bad {
		if ValidatePassword(p, "alice") == nil {
			t.Errorf("%q hätte abgelehnt werden müssen", p)
		}
	}
	if err := ValidatePassword("Tr1cky-Horse-Battery", "alice"); err != nil {
		t.Errorf("gutes Passwort abgelehnt: %v", err)
	}
}
