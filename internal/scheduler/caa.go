package scheduler

import (
	"context"
	"fmt"
	"time"

	"github.com/mawi-ch/AutoCert/internal/dnscheck"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// runCAAChecks prüft einmal täglich, ob CAA die Erneuerung öffentlicher Zertifikate verbieten würde, und alarmiert
// vorher (dns-caa-<id>) statt erst bei der fehlgeschlagenen Erneuerung.
func (s *Service) runCAAChecks(ctx context.Context, super store.AccessScope) {
	if s.acme == nil || !s.repo.IsPublicACMEEnabled() || time.Since(s.lastCAACheck) < 24*time.Hour {
		return
	}
	s.lastCAACheck = time.Now()
	settings := s.repo.GetSystemSettings(store.SystemRuntimeSettings{})
	issuers := map[string]string{} // Verzeichnis-URL -> CAA-Kennung
	for _, c := range s.repo.ListCertificates(super) {
		if c.SourceType != "public_acme" || c.RevokedAt != nil || c.RenewedByID != "" || time.Now().After(c.NotAfter) {
			continue
		}
		acc, err := s.repo.GetACMEAccount(super, c.ACMEAccountID)
		if err != nil {
			continue
		}
		issuer, ok := issuers[acc.DirectoryURL]
		if !ok {
			issuer = s.acme.CAAIssuer(ctx, acc.DirectoryURL)
			issuers[acc.DirectoryURL] = issuer
		}
		server, err := dnscheck.Server(settings.DNSServerFor(c.CommonName))
		if err != nil {
			return
		}
		key := "dns-caa-" + c.ID
		if bad := dnscheck.Forbidden(ctx, server, issuer, append([]string{c.CommonName}, c.SANDNS...)); bad != nil {
			s.problem(ctx, super, c, key, "warning", fmt.Sprintf("CAA verhindert die Erneuerung von %s", c.CommonName),
				fmt.Sprintf("Name: %s | CAA bei %s erlaubt %q nicht | Einträge: %s", bad.Args["checked"], bad.Args["name"], issuer, bad.Args["values"]))
			continue
		}
		s.resolve(ctx, super, c.TenantID, key)
	}
}
