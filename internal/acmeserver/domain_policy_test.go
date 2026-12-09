package acmeserver

import "testing"

func TestMatchesDomainPolicy(t *testing.T) {
	cases := []struct {
		pattern, name string
		want          bool
	}{
		{"www.example.com", "www.example.com", true},
		{"www.example.com", "WWW.Example.com.", true},
		{"www.example.com", "web.example.com", false},
		{"*.example.com", "a.example.com", true},
		{"*.example.com", "a.b.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "*.example.com", true},
		{"*.example.com", "evilexample.com", false},
		{"nas*.example.com", "nas01.example.com", true},
		{"nas*.example.com", "nas.example.com", true},
		{"nas*.example.com", "web.example.com", false},
		{"nas*.example.com", "nas01.sub.example.com", false},
		{"nas*.example.com", "nas01.example.com.evil.net", false},
		{"nas*.example.com", "*.example.com", false},
		{"nas*", "nas01", true},
		{"nas*", "nas.evil.com", false}, // used to be a prefix comparison
		{"*", "anything.example", true},
	}
	for _, c := range cases {
		if got := MatchesDomainPolicy(c.name, []string{c.pattern}); got != c.want {
			t.Errorf("MatchesDomainPolicy(%q, %q) = %v, erwartet %v", c.name, c.pattern, got, c.want)
		}
	}
}

func TestValidDomainPattern(t *testing.T) {
	for _, ok := range []string{"*", "www.example.com", "*.example.com", "nas*.example.com", "nas*", "a-b.example.com"} {
		if !ValidDomainPattern(ok) {
			t.Errorf("%q abgelehnt", ok)
		}
	}
	for _, bad := range []string{"", "www.*.example.com", "example.*", "a..b", "-a.example.com", "a_b.example.com", "exa mple.com", "[a-z].example.com", "a?.example.com"} {
		if ValidDomainPattern(bad) {
			t.Errorf("%q akzeptiert", bad)
		}
	}
}
