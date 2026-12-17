package scheduler

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mawi-ch/AutoCert/internal/acmeclient"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/monitor"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// revocationSuperseded is the RFC 5280 revocation reason for replaced certificates.
const revocationSuperseded = 4

// SetPublicACME connects the client for public CAs so public certificates are renewed automatically.
func (s *Service) SetPublicACME(m *acmeclient.Manager) { s.acme = m }

// LiveStatus: certificates that are still in use (not replaced, revoked or failed).
func LiveStatus(c *store.Certificate) bool {
	switch c.Status {
	case "issued", "active", "expiring_soon":
		return true
	}
	return false
}

// Renewable: AutoCert owns the key and knows all values for a reissue.
// ACME clients (certbot, win-acme …), imported certificates, and agent mTLS client certs renew themselves or not at all.
func Renewable(c *store.Certificate) bool {
	if c.PrivateKeySealed == nil {
		return false
	}
	if c.ManagedBy == "agent_mtls" || strings.HasPrefix(c.Name, "Agent mTLS: ") {
		return false
	}
	switch c.SourceType {
	case "", "internal_ca":
		return c.IssuingCAID != ""
	case "public_acme":
		return c.ACMEAccountID != "" && c.DNSProviderID != ""
	}
	return false
}

// renewThreshold: RenewBeforeDays of the certificate (default 14), at most a third of the lifetime,
// so short-lived certificates are not reissued in every cycle.
func renewThreshold(c *store.Certificate) time.Duration {
	days := c.RenewBeforeDays
	if days <= 0 {
		days = 14
	}
	th := time.Duration(days) * 24 * time.Hour
	if third := c.NotAfter.Sub(c.NotBefore) / 3; third > 0 && third < th {
		th = third
	}
	return th
}

func renewalBackoff(failCount int, err error) time.Duration {
	var backoff time.Duration
	switch {
	case failCount <= 1:
		backoff = 15 * time.Minute
	case failCount == 2:
		backoff = time.Hour
	case failCount == 3:
		backoff = 4 * time.Hour
	default:
		backoff = 12 * time.Hour
	}
	var rl *acmeclient.RateLimitError
	if errors.As(err, &rl) && rl.RetryAfter > backoff {
		backoff = min(rl.RetryAfter, 24*time.Hour)
	}
	return backoff
}

// ariShouldRenew evaluates an RFC 9773 suggested renewal window using deterministic per-certificate jitter.
func ariShouldRenew(certID string, start, end, now time.Time) bool {
	return !now.Before(ariRenewAt(certID, start, end))
}

// ariRenewAt picks the renewal time inside an RFC 9773 window: a deterministic per-certificate point (RFC 9773 §4.2
// recommends a random time in the window so clients do not renew all at once).
func ariRenewAt(certID string, start, end time.Time) time.Time {
	span := end.Sub(start)
	if span <= 0 {
		return end
	}
	h := sha256.Sum256([]byte(certID))
	frac := float64(binary.BigEndian.Uint64(h[:8])) / float64(^uint64(0))
	return start.Add(time.Duration(float64(span) * frac))
}

// NextRenewalAt is when the scheduler renews c: the renewal threshold before expiry, or earlier the
// point in the CA's ARI window. It does not account for a pending retry after a failure (NextRenewalAttemptAt).
func NextRenewalAt(c *store.Certificate) time.Time {
	at := c.NotAfter.Add(-renewThreshold(c))
	if c.ARIWindowStart != nil && c.ARIWindowEnd != nil {
		if ari := ariRenewAt(c.ID, *c.ARIWindowStart, *c.ARIWindowEnd); ari.Before(at) {
			at = ari
		}
	}
	return at
}

func (s *Service) tryLockRenew(certID string) bool {
	s.renewMu.Lock()
	defer s.renewMu.Unlock()
	if s.inFlight == nil {
		s.inFlight = map[string]bool{}
	}
	if s.inFlight[certID] {
		return false
	}
	s.inFlight[certID] = true
	return true
}

func (s *Service) unlockRenew(certID string) {
	s.renewMu.Lock()
	delete(s.inFlight, certID)
	s.renewMu.Unlock()
}

// RenewCertificate reissues a certificate with the same values, moves the targets over and redeploys.
// revokeAfterDays: nil = do not revoke the old certificate, 0 = immediately, n = after n days (reason superseded).
func (s *Service) RenewCertificate(ctx context.Context, scope store.AccessScope, certID string, revokeAfterDays *int) (*store.Certificate, error) {
	if !s.tryLockRenew(certID) {
		return nil, i18n.New("msg.api.cert_renewal_in_progress")
	}
	defer s.unlockRenew(certID)

	old, err := s.repo.GetCertificate(scope, certID)
	if err != nil {
		return nil, err
	}
	if !Renewable(old) || !LiveStatus(old) {
		return nil, i18n.New("msg.api.cert_not_renewable")
	}

	var next *store.Certificate
	switch old.SourceType {
	case "public_acme":
		if s.acme == nil || !s.repo.IsPublicACMEEnabled() {
			return nil, i18n.New("msg.api.acme_module_disabled")
		}
		acc, aErr := s.repo.GetACMEAccount(scope, old.ACMEAccountID)
		if aErr != nil {
			return nil, aErr
		}
		dp, dErr := s.repo.GetDNSProvider(scope, old.DNSProviderID)
		if dErr != nil {
			return nil, dErr
		}
		var replacesCertID string
		if leaf, pErr := pki.ParseCertPEM(old.CertPEM); pErr == nil {
			replacesCertID, _ = acmeclient.ComputeARICertID(leaf)
		}
		if fb := issuerFallback(s.repo, scope, old); fb != nil {
			acc, replacesCertID = fb, "" // RFC 9773 §5: replaces only names certificates of the same CA
			s.repo.RecordCertEvent(old.TenantID, old.ID, "issuer_fallback", map[string]string{"account": fb.Name})
		}
		orderCtx := acmeclient.WithProgress(ctx, func(code string, args map[string]string) {
			s.repo.RecordCertEvent(old.TenantID, old.ID, code, args)
		})
		next, err = s.acme.RequestOrRenewPublicCertWithOptions(orderCtx, scope, old.TenantID, old.Name, old.CommonName, old.SANDNS, old.KeyAlgorithm, acc, dp, acmeclient.OrderOptions{
			Profile:        old.ACMEProfile,
			ReplacesCertID: replacesCertID,
		})
	default:
		if s.pki == nil || !s.repo.IsInternalPKIEnabled() {
			return nil, i18n.New("msg.api.pki_module_disabled")
		}
		days := int(old.NotAfter.Sub(old.NotBefore).Hours() / 24)
		if days < 1 {
			days = 90
		}
		next, err = s.pki.IssueCertificateWithOptions(scope, old.TenantID, old.IssuingCAID, pki.IssueCertOptions{
			Name: old.Name, Profile: old.Profile, CommonName: old.CommonName,
			SANDNS: old.SANDNS, SANIPs: old.SANIPs, SANEmails: old.SANEmails,
			SubjectOrg: old.SubjectOrg, SubjectOU: old.SubjectOU, SubjectCountry: old.SubjectCountry, SubjectLocality: old.SubjectLocality,
			Owner: old.Owner, Notes: old.Notes, KeyAlgorithm: old.KeyAlgorithm, ValidityDays: days,
		})
	}
	if err != nil {
		s.repo.RecordCertEvent(old.TenantID, old.ID, "renew_failed", map[string]string{"error": err.Error()})
		return nil, err
	}
	// Carry over metadata that the issuance does not know.
	next.Owner, next.Notes = old.Owner, old.Notes
	next.ReplacesCertID = old.ID
	next.ACMEProfile = old.ACMEProfile
	next.FallbackACMEAccountID = old.FallbackACMEAccountID
	if old.SourceType == "public_acme" && next.ACMEAccountID != old.ACMEAccountID {
		next.FallbackACMEAccountID = old.ACMEAccountID // the fallback issued: the former primary becomes the fallback
	}
	if old.RenewBeforeDays > 0 {
		next.RenewBeforeDays = old.RenewBeforeDays
	}
	if err := s.repo.SaveCertificate(scope, next); err != nil {
		return nil, err
	}

	old.Status = "renewed"
	old.RenewedByID = next.ID
	// Only the issuing CA revokes public certificates; marking them locally would be misleading.
	if revokeAfterDays != nil && old.SourceType != "public_acme" {
		at := time.Now().UTC().Add(time.Duration(*revokeAfterDays) * 24 * time.Hour)
		old.RevokeAt = &at
	}
	if err := s.repo.SaveCertificate(scope, old); err != nil {
		return nil, err
	}
	if s.audit != nil {
		s.audit.Record(old.TenantID, scope.Actor, "internal", "cert.renewed", "certificate", next.ID, map[string]any{"replaces": old.ID, "cn": old.CommonName})
	}
	s.repo.RecordCertEvent(next.TenantID, next.ID, "renewed", map[string]string{
		"serial": next.SerialNumber, "not_after": next.NotAfter.UTC().Format("2006-01-02"), "by": scope.Actor,
	})

	for _, tg := range s.repo.ListTargets(scope) {
		if tg.TenantID != old.TenantID || tg.AssignedCertID != old.ID {
			continue
		}
		tg.AssignedCertID = next.ID
		if err := s.repo.SaveTarget(scope, tg); err == nil && tg.Enabled {
			_ = s.DeployAndReport(ctx, scope, tg.ID)
		}
	}
	for _, ep := range s.repo.ListEndpoints(scope) {
		if ep.TenantID == old.TenantID && ep.ExpectedCertID == old.ID {
			ep.ExpectedCertID = next.ID
			_ = s.repo.SaveEndpoint(scope, ep)
		}
	}
	if old.RevokeAt != nil && *revokeAfterDays == 0 {
		s.revokeDue(ctx, scope)
	}
	s.repo.SyncAudit()
	return next, nil
}

// DeployAndReport deploys to a target and reports failure or success to alerting.
func (s *Service) DeployAndReport(ctx context.Context, scope store.AccessScope, targetID string) error {
	if s.deploy == nil {
		return nil
	}
	_, err := s.deploy.DeployToTarget(ctx, scope, targetID)
	s.ReportDeploy(ctx, scope, targetID, err)
	return err
}

// ReportDeploy reports the result of a deployment to alerting (an error opens, a success closes the incident).
func (s *Service) ReportDeploy(ctx context.Context, scope store.AccessScope, targetID string, err error) {
	if s.alerts == nil {
		return
	}
	tg, gErr := s.repo.GetTarget(scope, targetID)
	if gErr != nil {
		return
	}
	dedup := "deploy-" + tg.ID
	if err != nil {
		_, _ = s.alerts.ReportProblem(ctx, scope, tg.TenantID, dedup, "critical",
			store.Text("msg.alert.deploy_failed", tg.Name), store.Text("msg.alert.error", err.Error()))
		return
	}
	s.alerts.ReportRecovery(ctx, scope, tg.TenantID, dedup)
}

// runCertLifecycle renews due certificates, alerts on expiry and failures and revokes replaced certificates.
func (s *Service) runCertLifecycle(ctx context.Context, super store.AccessScope) (int, error) {
	now := time.Now().UTC()
	var revokeAfter *int
	if d := s.repo.GetSystemSettings(store.SystemRuntimeSettings{}).RevokeReplacedAfterDays; d > 0 {
		revokeAfter = &d
	}
	due := map[string][]*store.Certificate{} // renewal group -> due certificates
	var order []string
	for _, c := range s.repo.ListCertificates(super) {
		expiryKey, renewKey := "cert-expiry-"+c.ID, "cert-renew-"+c.ID
		if !LiveStatus(c) {
			// Replaced or revoked: open alerts of this certificate are done.
			if c.Status == "renewed" || c.Status == "revoked" {
				s.resolve(ctx, super, c.TenantID, expiryKey, renewKey)
			}
			continue
		}
		if c.SourceType == "public_acme" && s.acme != nil && s.repo.IsPublicACMEEnabled() && (c.ARINextPollAt == nil || !now.Before(*c.ARINextPollAt)) {
			if acc, aErr := s.repo.GetACMEAccount(super, c.ACMEAccountID); aErr == nil {
				if leaf, pErr := pki.ParseCertPEM(c.CertPEM); pErr == nil {
					if ari, ariErr := s.acme.FetchRenewalInfo(ctx, acc.DirectoryURL, leaf); ariErr == nil && ari != nil {
						ws, we := ari.WindowStart, ari.WindowEnd
						if c.ARIWindowStart == nil || !c.ARIWindowStart.Equal(ws) || c.ARIWindowEnd == nil || !c.ARIWindowEnd.Equal(we) {
							s.repo.RecordCertEvent(c.TenantID, c.ID, "ari_window", map[string]string{
								"start": ws.UTC().Format(time.RFC3339), "end": we.UTC().Format(time.RFC3339), "url": ari.ExplanationURL,
							})
						}
						nextPoll := now.Add(ari.RetryAfter)
						c.ARIWindowStart = &ws
						c.ARIWindowEnd = &we
						c.ARIExplanationURL = ari.ExplanationURL
						c.ARINextPollAt = &nextPoll
						_ = s.repo.SaveCertificate(super, c)
					} else {
						nextPoll := now.Add(6 * time.Hour)
						c.ARINextPollAt = &nextPoll
						_ = s.repo.SaveCertificate(super, c)
					}
				}
			}
		}
		remaining := c.NotAfter.Sub(now)
		ariDue := c.ARIWindowStart != nil && c.ARIWindowEnd != nil && ariShouldRenew(c.ID, *c.ARIWindowStart, *c.ARIWindowEnd, now)
		if remaining > renewThreshold(c) && !ariDue {
			s.resolve(ctx, super, c.TenantID, expiryKey, renewKey)
			continue
		}
		if Renewable(c) && s.moduleEnabled(c) {
			if c.NextRenewalAttemptAt != nil && now.Before(*c.NextRenewalAttemptAt) {
				continue
			}
			// Orders over one DNS provider run one after another: parallel DNS-01 orders for the same name
			// (example.com and *.example.com) could remove each other's TXT records.
			group := "cert:" + c.ID
			if c.DNSProviderID != "" {
				group = "dns:" + c.DNSProviderID
			}
			if _, ok := due[group]; !ok {
				order = append(order, group)
			}
			due[group] = append(due[group], c)
			continue
		}
		if remaining <= 0 {
			continue // expired: an open alert remains, a new one is no longer created
		}
		severity := "warning"
		_, critDur := monitor.ExpiryThresholds(c.NotBefore, c.NotAfter)
		if critDur > 3*24*time.Hour {
			critDur = 3 * 24 * time.Hour
		}
		if remaining <= critDur {
			severity = "critical"
		}
		s.problem(ctx, super, c, expiryKey, severity, store.Text("msg.alert.cert_expiring", c.CommonName),
			store.Text("msg.alert.cert_expiring_details", c.NotAfter.Format("2006-01-02"), strconv.Itoa(int(remaining.Hours()/24)), c.SourceType))
	}

	// One slow order (DNS propagation, deployment) must not hold up the others.
	var (
		wg      sync.WaitGroup
		renewed atomic.Int64
		slots   = make(chan struct{}, maxParallelRenewals)
	)
	for _, group := range order {
		wg.Add(1)
		slots <- struct{}{}
		go func(certs []*store.Certificate) {
			defer func() { <-slots; wg.Done() }()
			for _, c := range certs {
				if s.renewDue(ctx, super, c, now, revokeAfter) {
					renewed.Add(1)
				}
			}
		}(due[group])
	}
	wg.Wait()
	s.revokeDue(ctx, super)
	return int(renewed.Load()), nil
}

// maxParallelRenewals bounds concurrent renewal groups (load on CAs, DNS providers and targets).
const maxParallelRenewals = 4

// renewDue renews one due certificate; on failure it schedules the next attempt with backoff and raises an alert.
func (s *Service) renewDue(ctx context.Context, super store.AccessScope, c *store.Certificate, now time.Time, revokeAfter *int) bool {
	_, err := s.RenewCertificate(ctx, super, c.ID, revokeAfter)
	if err == nil {
		return true
	}
	c.RenewalFailCount++
	nextAttempt := now.Add(renewalBackoff(c.RenewalFailCount, err))
	c.NextRenewalAttemptAt = &nextAttempt
	c.LastError = err.Error()
	_ = s.repo.SaveCertificate(super, c)
	s.problem(ctx, super, c, "cert-renew-"+c.ID, "critical", store.Text("msg.alert.renew_failed", c.CommonName),
		store.Text("msg.alert.renew_failed_details", strconv.Itoa(int(c.NotAfter.Sub(now).Hours()/24)), err.Error()))
	return false
}

// reconcileDeployments rolls out the assigned certificate again on targets whose installed certificate differs
// (failed deployment after a renewal, new assignment), with the renewal backoff. Targets never deployed are left to
// the operator, and targets waiting for an agent are skipped.
func (s *Service) reconcileDeployments(ctx context.Context, super store.AccessScope) {
	now := time.Now().UTC()
	for _, tg := range s.repo.ListTargets(super) {
		if !tg.Enabled || tg.AssignedCertID == "" || tg.DeployedCertID == tg.AssignedCertID || tg.LastDeployedAt == nil ||
			strings.HasPrefix(tg.LastDeployStatus, "queued_for_agent:") {
			continue
		}
		if tg.DeployFailCount > 0 && now.Before(tg.LastDeployedAt.Add(renewalBackoff(tg.DeployFailCount, nil))) {
			continue
		}
		_ = s.DeployAndReport(ctx, super, tg.ID)
	}
}

func (s *Service) moduleEnabled(c *store.Certificate) bool {
	if c.SourceType == "public_acme" {
		return s.acme != nil && s.repo.IsPublicACMEEnabled()
	}
	return s.pki != nil && s.repo.IsInternalPKIEnabled()
}

func (s *Service) problem(ctx context.Context, scope store.AccessScope, c *store.Certificate, key, severity string, title, details store.I18nText) {
	if s.alerts != nil {
		_, _ = s.alerts.ReportProblem(ctx, scope, c.TenantID, key, severity, title, details)
	}
}

func (s *Service) resolve(ctx context.Context, scope store.AccessScope, tenantID string, keys ...string) {
	if s.alerts == nil {
		return
	}
	for _, k := range keys {
		s.alerts.ReportRecovery(ctx, scope, tenantID, k)
	}
}

// revokeDue revokes replaced certificates whose RevokeAt has been reached and publishes the new CRLs.
func (s *Service) revokeDue(ctx context.Context, scope store.AccessScope) {
	if s.pki == nil {
		return
	}
	s.revokeMu.Lock()
	defer s.revokeMu.Unlock()
	now := time.Now().UTC()
	cas := map[string]bool{}
	for _, c := range s.repo.ListCertificates(scope) {
		if c.RevokeAt == nil || c.Status == "revoked" || c.RevokeAt.After(now) {
			continue
		}
		if _, err := s.pki.RevokeCertificate(scope, c.ID, revocationSuperseded); err != nil {
			continue
		}
		if s.audit != nil {
			s.audit.Record(c.TenantID, scope.Actor, "internal", "cert.revoked", "certificate", c.ID, map[string]any{"serial": c.SerialNumber, "reason": revocationSuperseded})
		}
		if c.IssuingCAID != "" {
			cas[c.IssuingCAID] = true
		}
	}
	for caID := range cas {
		if s.rev == nil {
			break
		}
		if bundle, err := s.rev.RefreshCRL(caID); err == nil && s.pubs != nil {
			s.pubs.PublishAll(ctx, scope, caID, bundle)
		}
	}
}

const agentOfflineThreshold = 10 * time.Minute

// runAgentHealthCheck marks agents missing heartbeats > 10 minutes as offline, opens incidents, and recovers when online.
func (s *Service) runAgentHealthCheck(ctx context.Context, super store.AccessScope) {
	now := time.Now().UTC()
	for _, ag := range s.repo.ListAgents(super) {
		if ag.LastSeenAt.IsZero() {
			continue
		}
		dedup := "agent-offline-" + ag.ID
		if now.Sub(ag.LastSeenAt) > agentOfflineThreshold {
			if ag.Status != "offline" {
				ag.Status = "offline"
				_ = s.repo.SaveAgent(super, ag)
			}
			if s.alerts != nil {
				_, _ = s.alerts.ReportProblem(ctx, super, ag.TenantID, dedup, "critical",
					store.Text("msg.alert.agent_offline", ag.Name),
					store.Text("msg.alert.agent_offline_details", ag.LastSeenAt.Format(time.RFC3339), strconv.Itoa(int(agentOfflineThreshold.Minutes()))))
			}
		} else if ag.Status == "online" && s.alerts != nil {
			s.alerts.ReportRecovery(ctx, super, ag.TenantID, dedup)
		}
	}
}

// fallbackAfterFailures is how many failed renewals in a row switch to the certificate's fallback ACME account.
const fallbackAfterFailures = 3

// issuerFallback returns the fallback ACME account once renewals failed fallbackAfterFailures times in a row
// (like certmagic's issuer list), or nil to keep the issuing account.
func issuerFallback(repo *store.Repository, scope store.AccessScope, c *store.Certificate) *store.ACMEAccount {
	if c.FallbackACMEAccountID == "" || c.RenewalFailCount < fallbackAfterFailures {
		return nil
	}
	acc, err := repo.GetACMEAccount(scope, c.FallbackACMEAccountID)
	if err != nil || acc.TenantID != c.TenantID {
		return nil
	}
	return acc
}
