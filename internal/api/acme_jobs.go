package api

import (
	"context"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/acmeclient"
	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// Public ACME orders and DNS-01 tests run in the background; the UI polls the live step history here.
// Steps of successful orders are also kept in the certificate's timeline (store.CertEvent).
// shortcut: failed new orders and DNS tests stay in memory only (last 20 per tenant, 24 h) plus the audit log; persist
// them too if operators need their steps after a restart.

const (
	jobsPerTenant  = 20
	maxRunningJobs = 10
	jobMaxAge      = 24 * time.Hour
	jobTimeout     = 15 * time.Minute
)

type jobStep struct {
	At   time.Time         `json:"at"`
	Code string            `json:"code"`
	Args map[string]string `json:"args,omitempty"`
}

type acmeJob struct {
	ID       string     `json:"id"`
	TenantID string     `json:"-"`
	Kind     string     `json:"kind"` // order | dns_test
	Subject  string     `json:"subject"`
	Status   string     `json:"status"` // running | ok | failed
	Steps    []jobStep  `json:"steps"`
	CertID   string     `json:"cert_id,omitempty"`
	Started  time.Time  `json:"started"`
	Finished *time.Time `json:"finished,omitempty"`
	err      error
}

type acmeJobs struct {
	mu      sync.Mutex
	baseCtx context.Context
	jobs    map[string]*acmeJob
}

func (s *acmeJobs) setBaseContext(ctx context.Context) {
	s.mu.Lock()
	s.baseCtx = ctx
	s.mu.Unlock()
}

// start creates a job and runs run in the background – independent of the HTTP request, so reloading
// the page does not abort the order.
func (s *acmeJobs) start(tenantID, kind, subject string, run func(ctx context.Context) (string, error)) *acmeJob {
	j, _ := s.tryStart(tenantID, kind, subject, run)
	return j
}

func (s *acmeJobs) tryStart(tenantID, kind, subject string, run func(ctx context.Context) (string, error)) (*acmeJob, bool) {
	j := &acmeJob{ID: store.NewUUID(), TenantID: tenantID, Kind: kind, Subject: subject, Status: "running", Steps: []jobStep{}, Started: time.Now().UTC()}
	s.mu.Lock()
	if s.jobs == nil {
		s.jobs = map[string]*acmeJob{}
	}
	running := 0
	for _, existing := range s.jobs {
		if existing.TenantID == tenantID && existing.Status == "running" {
			running++
		}
	}
	if running >= maxRunningJobs {
		s.mu.Unlock()
		return nil, false
	}
	parentCtx := s.baseCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	s.jobs[j.ID] = j
	s.pruneLocked(tenantID)
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(parentCtx, jobTimeout)
	ctx = acmeclient.WithProgress(ctx, func(code string, args map[string]string) {
		s.mu.Lock()
		j.Steps = append(j.Steps, jobStep{At: time.Now().UTC(), Code: code, Args: args})
		s.mu.Unlock()
	})
	go func() {
		defer cancel()
		certID, err := run(ctx)
		now := time.Now().UTC()
		s.mu.Lock()
		j.Finished, j.CertID, j.err, j.Status = &now, certID, err, "ok"
		if err != nil {
			j.Status = "failed"
		}
		s.mu.Unlock()
	}()
	return j, true
}

// pruneLocked removes jobs older than 24 h and keeps the newest 20 per tenant.
func (s *acmeJobs) pruneLocked(tenantID string) {
	var mine []*acmeJob
	for id, j := range s.jobs {
		if time.Since(j.Started) > jobMaxAge && j.Status != "running" {
			delete(s.jobs, id)
			continue
		}
		if j.TenantID == tenantID {
			mine = append(mine, j)
		}
	}
	sort.Slice(mine, func(a, b int) bool { return mine[a].Started.After(mine[b].Started) })
	for _, j := range mine[min(len(mine), jobsPerTenant):] {
		delete(s.jobs, j.ID)
	}
}

// view copies a job for output and translates the error into the language of the request.
func (s *acmeJobs) view(j *acmeJob, lang i18n.Lang) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]any{"id": j.ID, "kind": j.Kind, "subject": j.Subject, "status": j.Status, "steps": append([]jobStep{}, j.Steps...),
		"cert_id": j.CertID, "started": j.Started, "finished": j.Finished}
	if j.err != nil {
		out["error"] = i18n.Message(lang, j.err)
	}
	return out
}

func (p *Platform) handleListACMEJobs(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	p.jobs.mu.Lock()
	var mine []*acmeJob
	for _, j := range p.jobs.jobs {
		if j.TenantID == scope.TenantID {
			mine = append(mine, j)
		}
	}
	p.jobs.mu.Unlock()
	sort.Slice(mine, func(a, b int) bool { return mine[a].Started.After(mine[b].Started) })
	out := make([]map[string]any, 0, len(mine))
	for _, j := range mine {
		out = append(out, p.jobs.view(j, i18n.FromRequest(r)))
	}
	writeJSON(w, http.StatusOK, out)
}

func (p *Platform) handleGetACMEJob(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	p.jobs.mu.Lock()
	j := p.jobs.jobs[r.PathValue("id")]
	p.jobs.mu.Unlock()
	if j == nil || j.TenantID != scope.TenantID {
		p.fail(w, r, http.StatusNotFound, "msg.api.job_not_found")
		return
	}
	writeJSON(w, http.StatusOK, p.jobs.view(j, i18n.FromRequest(r)))
}
