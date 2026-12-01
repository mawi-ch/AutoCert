package scheduler

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/deploy"
	"github.com/mawi-ch/AutoCert/internal/monitor"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/revocation"
	"github.com/mawi-ch/AutoCert/internal/store"
)

type Status struct {
	Enabled          bool      `json:"enabled"`
	Running          bool      `json:"running"`
	IntervalMinutes  int       `json:"interval_minutes"`
	LastRunAt        time.Time `json:"last_run_at,omitempty"`
	NextRunAt        time.Time `json:"next_run_at,omitempty"`
	RunCount         int       `json:"run_count"`
	LastProbesCount  int       `json:"last_probes_count"`
	LastRenewedCount int       `json:"last_renewed_count"`
	LastCRLsCount    int       `json:"last_crls_count"`
	LastError        string    `json:"last_error,omitempty"`
}

// Service orchestriert periodische TLS-Endpunkt-Probes, Auto-Renewals (inkl. Target-Redeploy) und CRL-Refreshes.
type Service struct {
	repo     *store.Repository
	pki      *pki.Engine
	rev      *revocation.Service
	pubs     *revocation.PublisherDispatcher
	deploy   *deploy.Engine
	alerts   *monitor.AlertDispatcher
	audit    *audit.Logger
	interval time.Duration

	mu     sync.RWMutex
	status Status
}

func NewService(
	repo *store.Repository,
	pkiEngine *pki.Engine,
	rev *revocation.Service,
	pubs *revocation.PublisherDispatcher,
	deployEngine *deploy.Engine,
	alerts *monitor.AlertDispatcher,
	auditLog *audit.Logger,
	interval time.Duration,
) *Service {
	if interval <= 0 {
		interval = 15 * time.Minute
	}
	return &Service{
		repo:     repo,
		pki:      pkiEngine,
		rev:      rev,
		pubs:     pubs,
		deploy:   deployEngine,
		alerts:   alerts,
		audit:    auditLog,
		interval: interval,
		status: Status{
			Enabled:         true,
			IntervalMinutes: int(interval.Minutes()),
		},
	}
}

func (s *Service) Status() Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status
}

func (s *Service) Start(ctx context.Context) {
	s.mu.Lock()
	s.status.NextRunAt = time.Now().UTC().Add(30 * time.Second)
	s.mu.Unlock()

	go func() {
		initialTimer := time.NewTimer(30 * time.Second)
		defer initialTimer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-initialTimer.C:
			s.RunOnce(ctx)
		}

		ticker := time.NewTicker(s.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.RunOnce(ctx)
			}
		}
	}()
}

// RunOnce führt einen vollständigen Scheduler-Zyklus (TLS-Probes, Auto-Renewal, CRL-Refresh) sofort aus.
func (s *Service) RunOnce(ctx context.Context) Status {
	s.mu.Lock()
	if s.status.Running {
		cur := s.status
		s.mu.Unlock()
		return cur
	}
	s.status.Running = true
	s.status.LastError = ""
	s.mu.Unlock()

	super := store.AccessScope{IsSuperAdmin: true, Actor: "scheduler"}
	probes, errP := s.runEndpointProbes(ctx, super)
	renewed, errR := s.runCertAutoRenewal(ctx, super)
	crls, errC := s.runCRLRefresh(ctx, super)

	var errMsg string
	for _, e := range []error{errP, errR, errC} {
		if e != nil {
			if errMsg != "" {
				errMsg += "; "
			}
			errMsg += e.Error()
		}
	}

	now := time.Now().UTC()
	s.mu.Lock()
	s.status.Running = false
	s.status.LastRunAt = now
	s.status.NextRunAt = now.Add(s.interval)
	s.status.RunCount++
	s.status.LastProbesCount = probes
	s.status.LastRenewedCount = renewed
	s.status.LastCRLsCount = crls
	s.status.LastError = errMsg
	out := s.status
	s.mu.Unlock()

	if s.audit != nil {
		s.audit.Record("", "scheduler", "127.0.0.1", "scheduler.cycle_completed", "system", "scheduler", map[string]any{
			"probes":  probes,
			"renewed": renewed,
			"crls":    crls,
			"error":   errMsg,
		})
		s.repo.SyncAudit()
	}
	log.Printf("[Scheduler] Zyklus #%d abgeschlossen (Probes=%d, Renewed=%d, CRLs=%d)", out.RunCount, probes, renewed, crls)
	return out
}

func (s *Service) runEndpointProbes(ctx context.Context, super store.AccessScope) (int, error) {
	endpoints := s.repo.ListEndpoints(super)
	count := 0
	for _, ep := range endpoints {
		expectedThumb := ""
		if ep.ExpectedCertID != "" {
			if cert, err := s.repo.GetCertificate(super, ep.ExpectedCertID); err == nil {
				expectedThumb = cert.ThumbprintSHA256
			}
		}
		res, pErr := monitor.ProbeEndpoint(ctx, ep.Host, ep.Port, ep.Protocol, ep.SNI, expectedThumb)
		now := time.Now().UTC()
		ep.LastCheckedAt = &now
		if pErr != nil || res == nil {
			ep.HealthState = "unreachable"
			if pErr != nil {
				ep.LastError = pErr.Error()
			}
		} else {
			ep.ObservedThumbprint = res.ObservedThumbprint
			ep.ObservedNotAfter = &res.NotAfter
			ep.DaysRemaining = res.DaysRemaining
			ep.ThumbprintMatches = res.ThumbprintMatches
			ep.ChainValid = res.ChainLength > 0
			ep.HealthState = res.HealthState
			ep.LastError = ""
		}
		_ = s.repo.SaveEndpoint(super, ep)
		count++

		if s.alerts != nil {
			dedup := fmt.Sprintf("endpoint-%s", ep.ID)
			if ep.HealthState != "healthy" {
				_, _ = s.alerts.ReportProblem(ctx, super, ep.TenantID, dedup, ep.HealthState,
					fmt.Sprintf("TLS-Endpunkt %s (%s:%d) %s", ep.Name, ep.Host, ep.Port, ep.HealthState),
					fmt.Sprintf("Restlaufzeit: %d Tage | Fehler: %s", ep.DaysRemaining, ep.LastError))
			} else {
				s.alerts.ReportRecovery(ctx, super, ep.TenantID, dedup)
			}
		}
	}
	return count, nil
}

func (s *Service) runCertAutoRenewal(ctx context.Context, super store.AccessScope) (int, error) {
	if s.pki == nil || !s.repo.IsInternalPKIEnabled() {
		return 0, nil
	}
	now := time.Now().UTC()
	certs := s.repo.ListCertificates(super)
	targets := s.repo.ListTargets(super)
	renewed := 0

	for _, c := range certs {
		if c.Status != "active" || c.IssuingCAID == "" {
			continue
		}
		if c.SourceType != "" && c.SourceType != "internal_ca" {
			continue
		}
		totalLife := c.NotAfter.Sub(c.NotBefore)
		remaining := c.NotAfter.Sub(now)
		if totalLife <= 0 || remaining > 14*24*time.Hour && float64(remaining)/float64(totalLife) > 0.30 {
			continue
		}
		days := int(totalLife.Hours() / 24)
		if days < 1 {
			days = 90
		}
		newCert, err := s.pki.IssueCertificate(super, c.TenantID, c.IssuingCAID, c.Name, c.Profile, c.CommonName, c.SANDNS, c.SANIPs, c.KeyAlgorithm, days)
		if err != nil {
			continue
		}
		c.Status = "renewed"
		_ = s.repo.SaveCertificate(super, c)
		renewed++

		for _, tg := range targets {
			if tg.AssignedCertID == c.ID {
				tg.AssignedCertID = newCert.ID
				_ = s.repo.SaveTarget(super, tg)
				if s.deploy != nil {
					_, _ = s.deploy.DeployToTarget(ctx, super, tg.ID)
				}
			}
		}
	}
	return renewed, nil
}

func (s *Service) runCRLRefresh(ctx context.Context, super store.AccessScope) (int, error) {
	if s.rev == nil || !s.repo.IsInternalPKIEnabled() {
		return 0, nil
	}
	cas := s.repo.ListCAs(super)
	count := 0
	for _, ca := range cas {
		if ca.CAType == "root" || ca.Status != "active" {
			continue
		}
		bundle, err := s.rev.GenerateCRL(ca.ID)
		if err != nil {
			continue
		}
		count++
		if s.pubs != nil {
			s.pubs.PublishAll(ctx, super, ca.TenantID, bundle)
		}
	}
	return count, nil
}
