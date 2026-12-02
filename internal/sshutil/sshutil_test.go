package sshutil

import "testing"

func TestValidateTarget(t *testing.T) {
	ok := [][2]string{{"deploy", "srv01.example.ch"}, {"root", "10.0.0.5"}, {"svc_a", "fe80::1"}}
	for _, c := range ok {
		if err := ValidateTarget(c[0], c[1], 22); err != nil {
			t.Errorf("%v abgelehnt: %v", c, err)
		}
	}
	bad := [][2]string{{"-oProxyCommand=x", "h"}, {"u", "-oProxyCommand=id"}, {"u", "h;id"}, {"u@x", "h"}, {"u", "h h"}, {"", "h"}}
	for _, c := range bad {
		if ValidateTarget(c[0], c[1], 22) == nil {
			t.Errorf("%v hätte abgelehnt werden müssen", c)
		}
	}
	if ValidateTarget("u", "h", 0) == nil {
		t.Error("Port 0 akzeptiert")
	}
}

func TestValidatePath(t *testing.T) {
	if ValidatePath("/etc/ssl/fullchain.pem") != nil {
		t.Error("normaler Pfad abgelehnt")
	}
	for _, p := range []string{"", "-rf", "/a b", "/a$(id)", "/a;b", "/a\"b", "/a`id`"} {
		if ValidatePath(p) == nil {
			t.Errorf("%q akzeptiert", p)
		}
	}
}
