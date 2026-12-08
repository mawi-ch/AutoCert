package acmeclient

import "testing"

// Eine Order mit mehreren Namen legt mehrere TXT an; jeder muss mit seiner eigenen ID gelöscht werden.
func TestRecordIDsPerRecord(t *testing.T) {
	var r recordIDs
	r.put("_acme-challenge.a.example.ch", "v1", "id-a")
	r.put("_acme-challenge.example.ch", "v2", "id-apex")
	r.put("_acme-challenge.example.ch", "v3", "id-wild") // Wildcard + Apex: gleicher Name, anderer Wert
	for _, c := range []struct{ fqdn, val, want string }{
		{"_acme-challenge.a.example.ch", "v1", "id-a"},
		{"_acme-challenge.example.ch", "v3", "id-wild"},
		{"_acme-challenge.example.ch", "v2", "id-apex"},
		{"_acme-challenge.example.ch", "v2", ""}, // schon gelöscht
	} {
		if got := r.take(c.fqdn, c.val); got != c.want {
			t.Errorf("take(%s, %s) = %q, erwartet %q", c.fqdn, c.val, got, c.want)
		}
	}
}
