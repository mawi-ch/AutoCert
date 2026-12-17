package dnspersist

import (
	"testing"
	"time"
)

// Test vectors of draft-ietf-acme-dns-persist-03 §13.2.
func TestAccountURIVectors(t *testing.T) {
	const key, acct = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", "https://ca.example/acct/123"
	for domain, want := range map[string]string{
		"example.com":        "5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw",
		"*":                  "NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug",
		"xn--fa-hia.example": "dc3zyKBvsc9_vyWQoZSyM4fgcN0d7jnr61730r7ekAw",
	} {
		if got := AccountURI("https://ca.example/account-hash/", domain, key, acct); got != "https://ca.example/account-hash/sha-256/"+want {
			t.Errorf("%s: got %s", domain, got)
		}
	}
}

func TestValid(t *testing.T) {
	now := time.Unix(2000, 0)
	acc := "https://ca.example/account-hash/sha-256/abc"
	iss := []string{"ca.example"}
	ok := func(txts []string, wildcard bool) bool {
		v, _ := Valid(txts, iss, []string{acc}, wildcard, now)
		return v
	}
	if !ok([]string{"ca.example; accounturi=" + acc}, false) {
		t.Error("plain record must validate")
	}
	if !ok([]string{"ca.example;AccountURI=" + acc + "; Policy=WILDCARD; persistUntil=2000"}, true) {
		t.Error("case-insensitive names, wildcard policy and persistUntil at the boundary must validate")
	}
	for name, txts := range map[string][]string{
		"other issuer":     {"CA.example; accounturi=" + acc},
		"other account":    {"ca.example; accounturi=" + acc + "x"},
		"expired":          {"ca.example; accounturi=" + acc + "; persistUntil=1999"},
		"duplicate param":  {"ca.example; accounturi=" + acc + "; accounturi=" + acc},
		"bad persistUntil": {"ca.example; accounturi=" + acc + "; persistUntil=+3000"},
		"split records":    {"ca.example; policy=wildcard", "ca.example; accounturi=" + acc},
	} {
		if ok(txts, name == "split records") {
			t.Errorf("%s must not validate", name)
		}
	}
	if ok([]string{"ca.example; accounturi=" + acc}, true) {
		t.Error("wildcard needs policy=wildcard")
	}
}

func TestValidReturnsLatestPersistUntil(t *testing.T) {
	acc := "p/sha-256/x"
	rec := func(until string) string { return "ca.example; accounturi=" + acc + until }
	if _, u := Valid([]string{rec("; persistUntil=5000"), rec("; persistUntil=9000")}, []string{"ca.example"}, []string{acc}, false, time.Unix(1, 0)); u == nil || u.Unix() != 9000 {
		t.Fatalf("latest persistUntil expected, got %v", u)
	}
	if _, u := Valid([]string{rec("; persistUntil=5000"), rec("")}, []string{"ca.example"}, []string{acc}, false, time.Unix(1, 0)); u != nil {
		t.Fatalf("a record without persistUntil must lift the limit, got %v", u)
	}
}
