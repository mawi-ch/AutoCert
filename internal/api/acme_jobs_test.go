package api

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

func TestRedundantWildcardAndAlias(t *testing.T) {
	cases := []struct {
		names []string
		want  string
	}{
		{[]string{"*.scadox.ch", "nas01.scadox.ch"}, "nas01.scadox.ch"},
		{[]string{"*.scadox.ch", "scadox.ch"}, ""},       // the apex is not covered
		{[]string{"*.scadox.ch", "a.b.scadox.ch"}, ""},   // nor two levels deeper
		{[]string{"www.scadox.ch", "nas.scadox.ch"}, ""}, // kein Wildcard
		{[]string{"*.a.scadox.ch", "x.a.scadox.ch"}, "x.a.scadox.ch"},
	}
	for _, c := range cases {
		if _, got := redundantWithWildcard(c.names); got != c.want {
			t.Errorf("%v: erhalten %q, erwartet %q", c.names, got, c.want)
		}
	}
	for alias, ok := range map[string]bool{"": true, "acme-auth.example.com": true, "admin": false, "bad_zone.example.com": false} {
		if validAliasDomain(alias) != ok {
			t.Errorf("validAliasDomain(%q) != %v", alias, ok)
		}
	}
}

func TestACMEJobsTenantIsolationAndCap(t *testing.T) {
	e := newRBACEnv(t)
	j := startJob(&e.plat.jobs, e.tenant.ID, "order", "www.example.ch", func(context.Context) (string, error) {
		return "", i18n.New("msg.acme.challenge_invalid", "www.example.ch", "No TXT record found")
	})
	var code int
	var body string
	for range 100 { // the job runs in the background
		if code, body = e.do("tauditor", "GET", "/api/v1/acme-jobs/"+j.ID, nil); !strings.Contains(body, `"status":"running"`) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if code != 200 || !strings.Contains(body, `"status":"failed"`) || !strings.Contains(body, "No TXT record found") {
		t.Fatalf("eigener Job: %d %s", code, body)
	}
	other := startJob(&e.plat.jobs, "anderer-mandant", "order", "x", func(context.Context) (string, error) { return "", errors.New("x") })
	if code, _ := e.do("tauditor", "GET", "/api/v1/acme-jobs/"+other.ID, nil); code != 404 {
		t.Errorf("fremder Job: erwartet 404, erhalten %d", code)
	}
	if _, body := e.do("tauditor", "GET", "/api/v1/acme-jobs", nil); strings.Contains(body, other.ID) {
		t.Error("Liste enthält fremden Job")
	}
	for range jobsPerTenant + 5 {
		startJob(&e.plat.jobs, e.tenant.ID, "dns_test", "y", func(context.Context) (string, error) { return "", nil })
	}
	e.plat.jobs.mu.Lock()
	n := 0
	for _, x := range e.plat.jobs.jobs {
		if x.TenantID == e.tenant.ID {
			n++
		}
	}
	e.plat.jobs.mu.Unlock()
	if n > jobsPerTenant {
		t.Errorf("%d Jobs behalten, höchstens %d erwartet", n, jobsPerTenant)
	}
}

func startJob(s *acmeJobs, tenantID, kind, subject string, run func(ctx context.Context) (string, error)) *acmeJob {
	j, _ := s.tryStart(tenantID, kind, subject, run)
	return j
}
