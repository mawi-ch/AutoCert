package acmeclient

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/modules"
)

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

func TestModuleSolverCleansUpEveryRecord(t *testing.T) {
	var mu sync.Mutex
	created, deleted := map[string]string{}, []string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodPost {
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			id := fmt.Sprintf("rec-%d", len(created)+1)
			created[id] = in["name"] + "=" + in["value"]
			fmt.Fprintf(w, `{"id":%q}`, id)
			return
		}
		deleted = append(deleted, strings.TrimPrefix(r.URL.Path, "/records/"))
	}))
	defer srv.Close()
	m, err := modules.Parse([]byte(`{"schema":1,"kind":"dns","id":"test.dns","version":"1.0.0","name":"T","publisher":"T",
	  "fields":[{"key":"base_url","label":{"de":"U"}},{"key":"insecure_skip_tls","label":{"de":"I"},"type":"checkbox"},{"key":"zone","label":{"de":"Z"}}],
	  "actions":{"present":[{"name":"c","method":"POST","path":"/records","body":"{\"name\":{{rec.name|json}},\"value\":{{rec.value|json}}}","extract":{"id":"json:id"}}],
	             "cleanup":[{"name":"d","method":"DELETE","path":"/records/{{var.id|url}}"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	modules.SetActive([]*modules.Manifest{m})
	t.Cleanup(func() { modules.SetActive(nil) })
	s, err := NewSolver("module:test.dns", []byte(fmt.Sprintf(`{"base_url":%q,"insecure_skip_tls":true,"zone":"example.ch"}`, srv.URL)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, v := range []string{"a", "b"} { // Wildcard + Apex: gleicher Name, zwei Werte
		if err := s.PresentTXT(ctx, "_acme-challenge.example.ch", v); err != nil {
			t.Fatal(err)
		}
	}
	if created["rec-1"] != "_acme-challenge=a" {
		t.Errorf("relativer Name: %v", created)
	}
	for _, v := range []string{"a", "b"} {
		_ = s.CleanUpTXT(ctx, "_acme-challenge.example.ch", v)
	}
	if strings.Join(deleted, ",") != "rec-1,rec-2" {
		t.Errorf("gelöscht: %v, erwartet rec-1,rec-2", deleted)
	}
}

// RRset-APIs (z. B. deSEC) ersetzen alle Werte eines Namens: rec.values muss beim Anlegen alle aktiven
// Werte enthalten und beim Aufräumen die übrigen, zuletzt eine leere Liste.
func TestModuleSolverRRsetValues(t *testing.T) {
	var bodies []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
	}))
	defer srv.Close()
	m, err := modules.Parse([]byte(`{"schema":1,"kind":"dns","id":"test.rrset","version":"1.0.0","name":"T","publisher":"T",
	  "fields":[{"key":"base_url","label":{"de":"U"}},{"key":"insecure_skip_tls","label":{"de":"I"},"type":"checkbox"}],
	  "actions":{"present":[{"name":"p","method":"PATCH","path":"/rrsets","body":"{{rec.values|txtlist}}"}],
	             "cleanup":[{"name":"c","method":"PATCH","path":"/rrsets","body":"{{rec.values|txtlist}}"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	modules.SetActive([]*modules.Manifest{m})
	t.Cleanup(func() { modules.SetActive(nil) })
	s, err := NewSolver("module:test.rrset", []byte(fmt.Sprintf(`{"base_url":%q,"insecure_skip_tls":true}`, srv.URL)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, v := range []string{"a", "b"} {
		if err := s.PresentTXT(ctx, "_acme-challenge.example.ch", v); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []string{"a", "b"} {
		if err := s.CleanUpTXT(ctx, "_acme-challenge.example.ch", v); err != nil {
			t.Fatal(err)
		}
	}
	want := `["\"a\""]|["\"a\"","\"b\""]|["\"b\""]|[]`
	if got := strings.Join(bodies, "|"); got != want {
		t.Errorf("Bodies %s, erwartet %s", got, want)
	}
}
