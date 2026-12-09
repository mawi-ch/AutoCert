package scheduler

import (
	"context"
	"strconv"
	"time"

	"github.com/mawi-ch/AutoCert/internal/acmeclient"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// revocationSuperseded ist der RFC-5280-Sperrgrund für ersetzte Zertifikate.
const revocationSuperseded = 4

// SetPublicACME verbindet den Client für öffentliche CAs, damit öffentliche Zertifikate automatisch erneuert werden.
func (s *Service) SetPublicACME(m *acmeclient.Manager) { s.acme = m }

// liveStatus: Zertifikate, die noch im Einsatz sind (nicht ersetzt, gesperrt oder fehlerhaft).
func liveStatus(c *store.Certificate) bool {
	switch c.Status {
	case "issued", "active", "expiring_soon":
		return true
	}
	return false
}

// Renewable: AutoCert besitzt den Schlüssel und kennt alle Werte für eine Neuausstellung.
// ACME-Clients (certbot, win-acme …) und importierte Zertifikate erneuern sich selbst bzw. gar nicht.
func Renewable(c *store.Certificate) bool {
	if c.PrivateKeySealed == nil {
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

// renewThreshold: RenewBeforeDays des Zertifikats (Standard 14), höchstens ein Drittel der Laufzeit,
// damit kurzlebige Zertifikate nicht in jedem Zyklus neu ausgestellt werden.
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

// RenewCertificate stellt ein Zertifikat mit denselben Werten neu aus, hängt die Ziele um und verteilt neu.
// revokeAfterDays: nil = altes Zertifikat nicht sperren, 0 = sofort, n = nach n Tagen (Grund superseded).
func (s *Service) RenewCertificate(ctx context.Context, scope store.AccessScope, certID string, revokeAfterDays *int) (*store.Certificate, error) {
	old, err := s.repo.GetCertificate(scope, certID)
	if err != nil {
		return nil, err
	}
	if !Renewable(old) || !liveStatus(old) {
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
		next, err = s.acme.RequestOrRenewPublicCert(ctx, scope, old.TenantID, old.Name, old.CommonName, old.SANDNS, old.KeyAlgorithm, acc, dp)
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
		return nil, err
	}
	// Metadaten übernehmen, die die Ausstellung nicht kennt.
	next.Owner, next.Notes = old.Owner, old.Notes
	if old.RenewBeforeDays > 0 {
		next.RenewBeforeDays = old.RenewBeforeDays
	}
	if err := s.repo.SaveCertificate(scope, next); err != nil {
		return nil, err
	}

	old.Status = "renewed"
	old.RenewedByID = next.ID
	// Öffentliche Zertifikate sperrt nur die ausstellende CA; lokal markieren wäre irreführend.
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

	for _, tg := range s.repo.ListTargets(scope) {
		if tg.AssignedCertID != old.ID {
			continue
		}
		tg.AssignedCertID = next.ID
		if err := s.repo.SaveTarget(scope, tg); err == nil {
			_ = s.DeployAndReport(ctx, scope, tg.ID)
		}
	}
	if old.RevokeAt != nil && *revokeAfterDays == 0 {
		s.revokeDue(ctx, scope)
	}
	s.repo.SyncAudit()
	return next, nil
}

// DeployAndReport verteilt auf ein Ziel und meldet Fehlschlag bzw. Erfolg an die Alarmierung.
func (s *Service) DeployAndReport(ctx context.Context, scope store.AccessScope, targetID string) error {
	if s.deploy == nil {
		return nil
	}
	_, err := s.deploy.DeployToTarget(ctx, scope, targetID)
	s.ReportDeploy(ctx, scope, targetID, err)
	return err
}

// ReportDeploy meldet das Ergebnis einer Verteilung an die Alarmierung (Fehler öffnet, Erfolg schliesst den Vorfall).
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

// runCertLifecycle erneuert fällige Zertifikate, alarmiert bei Ablauf und Fehlschlägen und sperrt ersetzte Zertifikate.
func (s *Service) runCertLifecycle(ctx context.Context, super store.AccessScope) (int, error) {
	now := time.Now().UTC()
	var revokeAfter *int
	if d := s.repo.GetSystemSettings(store.SystemRuntimeSettings{}).RevokeReplacedAfterDays; d > 0 {
		revokeAfter = &d
	}
	renewed := 0
	for _, c := range s.repo.ListCertificates(super) {
		expiryKey, renewKey := "cert-expiry-"+c.ID, "cert-renew-"+c.ID
		if !liveStatus(c) {
			// Ersetzt oder gesperrt: offene Alarme dieses Zertifikats sind erledigt.
			if c.Status == "renewed" || c.Status == "revoked" {
				s.resolve(ctx, super, c.TenantID, expiryKey, renewKey)
			}
			continue
		}
		remaining := c.NotAfter.Sub(now)
		if remaining > renewThreshold(c) {
			s.resolve(ctx, super, c.TenantID, expiryKey, renewKey)
			continue
		}
		if Renewable(c) && s.moduleEnabled(c) {
			if _, err := s.RenewCertificate(ctx, super, c.ID, revokeAfter); err != nil {
				s.problem(ctx, super, c, renewKey, "critical", store.Text("msg.alert.renew_failed", c.CommonName),
					store.Text("msg.alert.renew_failed_details", strconv.Itoa(int(remaining.Hours()/24)), err.Error()))
				continue
			}
			renewed++
			continue
		}
		if remaining <= 0 {
			continue // abgelaufen: ein offener Alarm bleibt bestehen, ein neuer wird nicht mehr erzeugt
		}
		severity := "warning"
		if remaining <= 3*24*time.Hour {
			severity = "critical"
		}
		s.problem(ctx, super, c, expiryKey, severity, store.Text("msg.alert.cert_expiring", c.CommonName),
			store.Text("msg.alert.cert_expiring_details", c.NotAfter.Format("2006-01-02"), strconv.Itoa(int(remaining.Hours()/24)), c.SourceType))
	}
	s.revokeDue(ctx, super)
	return renewed, nil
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

// revokeDue sperrt ersetzte Zertifikate, deren RevokeAt erreicht ist, und veröffentlicht die neuen CRLs.
func (s *Service) revokeDue(ctx context.Context, scope store.AccessScope) {
	if s.pki == nil {
		return
	}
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
