package scheduler

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"strconv"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/acmeclient"
	"github.com/mawi-ch/AutoCert/internal/agentrelease"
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

// Service orchestrates periodic TLS endpoint probes, renewals including alerts (with target redeploy) and CRL refreshes.
type Service struct {
	repo     *store.Repository
	pki      *pki.Engine
	rev      *revocation.Service
	pubs     *revocation.PublisherDispatcher
	deploy   *deploy.Engine
	alerts   *monitor.AlertDispatcher
	acme     *acmeclient.Manager
	audit    *audit.Logger
	interval time.Duration
	// lastCAACheck: only used within the running cycle (RunOnce never runs in parallel).
	lastCAACheck time.Time

	mu      sync.RWMutex
	status  Status
	renewMu sync.Mutex
	// revokeMu serializes revokeDue: parallel renewals would otherwise revoke and audit one certificate twice.
	revokeMu sync.Mutex
	inFlight map[string]bool

	// releases provides signed agent binaries; lastReleaseFetch is only used by the agent update loop.
	releases         *agentrelease.Store
	lastReleaseFetch time.Time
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
		inFlight: map[string]bool{},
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
	s.startAgentUpdates(ctx)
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

// RunOnce runs a complete scheduler cycle (TLS probes, auto renewal, CRL refresh) immediately.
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

	var (
		probes, renewed, crls int
		errP, errR, errC      error
		panicErr              string
	)
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				panicErr = fmt.Sprintf("scheduler panic recovered: %v", rec)
				log.Printf("[Scheduler] PANIC recovered: %v", rec)
			}
		}()
		super := store.AccessScope{IsSuperAdmin: true, Actor: "scheduler"}
		probes, errP = s.runEndpointProbes(ctx, super)
		renewed, errR = s.runCertLifecycle(ctx, super)
		s.reconcileDeployments(ctx, super)
		crls, errC = s.runCRLRefresh(ctx, super)
		s.runCAAChecks(ctx, super)
		s.runAgentHealthCheck(ctx, super)
	}()

	var errMsg string
	for _, e := range []error{errP, errR, errC} {
		if e != nil {
			if errMsg != "" {
				errMsg += "; "
			}
			errMsg += e.Error()
		}
	}
	if panicErr != "" {
		if errMsg != "" {
			errMsg += "; "
		}
		errMsg += panicErr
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
	log.Printf("[Scheduler] cycle #%d done (probes=%d, renewed=%d, CRLs=%d)", out.RunCount, probes, renewed, crls)
	return out
}

func (s *Service) runEndpointProbes(ctx context.Context, super store.AccessScope) (int, error) {
	endpoints := s.repo.ListEndpoints(super)
	count := 0
	for _, ep := range endpoints {
		expectedThumb := ""
		if ep.ExpectedCertID != "" {
			if cert, err := s.repo.GetCertificate(super, ep.ExpectedCertID); err == nil && cert.TenantID == ep.TenantID {
				expectedThumb = cert.ThumbprintSHA256
			}
		}
		if ep.RelayAgentID != "" {
			payload, _ := json.Marshal(map[string]any{
				"endpoint_id":         ep.ID,
				"host":                ep.Host,
				"port":                ep.Port,
				"protocol":            ep.Protocol,
				"sni":                 ep.SNI,
				"expected_thumbprint": expectedThumb,
			})
			_ = s.repo.EnqueueAgentJob(super, &store.AgentJob{
				TenantID:    ep.TenantID,
				AgentID:     ep.RelayAgentID,
				TargetID:    ep.ID,
				JobType:     "tls_probe",
				PayloadJSON: payload,
			})
			count++
			continue
		}
		roots := monitor.TenantRootPool(s.repo.ListCAs(store.AccessScope{TenantID: ep.TenantID}))
		res, pErr := monitor.ProbeEndpointWithRoots(ctx, ep.Host, ep.Port, ep.Protocol, ep.SNI, expectedThumb, roots)
		now := time.Now().UTC()
		ep.LastCheckedAt = &now
		if pErr != nil || res == nil {
			ep.HealthState = "unreachable"
			ep.ChainValid = false
			if pErr != nil {
				ep.LastError = pErr.Error()
			}
		} else {
			ep.ObservedThumbprint = res.ObservedThumbprint
			ep.ObservedNotAfter = &res.NotAfter
			ep.DaysRemaining = res.DaysRemaining
			ep.ThumbprintMatches = res.ThumbprintMatches
			ep.ChainValid = res.ChainValid && res.HostnameValid
			ep.HostnameValid = res.HostnameValid
			ep.TLSVersion = res.TLSVersion
			ep.CipherSuite = res.CipherSuite
			ep.KeyExchange = res.KeyExchange
			ep.HealthState = res.HealthState
			ep.LastError = res.VerifyError
		}
		_ = s.repo.SaveEndpoint(super, ep)
		count++

		if s.alerts != nil {
			dedup := fmt.Sprintf("endpoint:%s", ep.ID)
			if ep.HealthState != "healthy" {
				_, _ = s.alerts.ReportProblem(ctx, super, ep.TenantID, dedup, ep.HealthState,
					store.Text("msg.alert.endpoint_state", ep.Name, ep.Host, strconv.Itoa(ep.Port), ep.HealthState),
					store.Text("msg.alert.endpoint_state_details", strconv.Itoa(ep.DaysRemaining), ep.LastError))
			} else {
				s.alerts.ReportRecovery(ctx, super, ep.TenantID, dedup)
			}
		}
	}
	return count, nil
}

func (s *Service) runCRLRefresh(ctx context.Context, super store.AccessScope) (int, error) {
	if s.rev == nil || !s.repo.IsInternalPKIEnabled() {
		return 0, nil
	}
	cas := s.repo.ListCAs(super)
	count := 0
	for _, ca := range cas {
		if ca.CAType == "root" {
			if len(ca.RootCRLDER) > 0 && s.alerts != nil {
				if crl, err := x509.ParseRevocationList(ca.RootCRLDER); err == nil {
					dedup := fmt.Sprintf("root_crl:%s", ca.ID)
					rem := time.Until(crl.NextUpdate)
					if rem < 30*24*time.Hour {
						sev := "warning"
						if rem < 7*24*time.Hour {
							sev = "critical"
						}
						days := int(math.Ceil(rem.Hours() / 24))
						_, _ = s.alerts.ReportProblem(ctx, super, ca.TenantID, dedup, sev,
							store.Text("msg.alert.root_crl_expiring", ca.CommonName),
							store.Text("msg.alert.root_crl_expiring_details", crl.NextUpdate.UTC().Format("2006-01-02"), strconv.Itoa(days)))
					} else {
						s.alerts.ReportRecovery(ctx, super, ca.TenantID, dedup)
					}
				}
			}
			continue
		}
		if ca.Status != "active" {
			continue
		}
		if ca.OCSPResponderNotAfter != nil && time.Until(*ca.OCSPResponderNotAfter) < 30*24*time.Hour {
			if rotatedCA, oErr := s.pki.IssueDelegatedOCSPResponder(super, ca.ID, 90); oErr == nil {
				s.rev.InvalidateOCSPCache(rotatedCA.ID)
				if s.audit != nil {
					s.audit.Record(ca.TenantID, "scheduler", "127.0.0.1", "pki.ocsp_responder_rotated", "ca", ca.ID, map[string]any{
						"slug":      ca.Slug,
						"not_after": rotatedCA.OCSPResponderNotAfter,
					})
				}
			}
		}
		if !s.rev.NeedsCRLRefresh(ca) {
			continue
		}
		bundle, err := s.rev.RefreshCRL(ca.ID)
		if err != nil {
			continue
		}
		count++
		if s.pubs != nil {
			s.pubs.PublishAll(ctx, super, ca.ID, bundle)
		}
	}
	return count, nil
}
