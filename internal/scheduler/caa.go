package scheduler

import (
	"context"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/dnscheck"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// runCAAChecks checks once a day whether CAA would forbid the renewal of public certificates and alerts
// beforehand (dns-caa-<id>) instead of only when the renewal fails.
func (s *Service) runCAAChecks(ctx context.Context, super store.AccessScope) {
	if s.acme == nil || !s.repo.IsPublicACMEEnabled() || time.Since(s.lastCAACheck) < 24*time.Hour {
		return
	}
	s.lastCAACheck = time.Now()
	settings := s.repo.GetSystemSettings(store.SystemRuntimeSettings{})
	issuers := map[string][]string{} // directory URL -> CAA identifiers
	for _, c := range s.repo.ListCertificates(super) {
		if c.SourceType != "public_acme" || c.RevokedAt != nil || c.RenewedByID != "" || time.Now().After(c.NotAfter) {
			continue
		}
		acc, err := s.repo.GetACMEAccount(super, c.ACMEAccountID)
		if err != nil {
			continue
		}
		issList, ok := issuers[acc.DirectoryURL]
		if !ok {
			issList = s.acme.CAAIssuers(ctx, acc.DirectoryURL)
			issuers[acc.DirectoryURL] = issList
		}
		if len(issList) == 0 {
			continue
		}
		key := "dns-caa-" + c.ID
		var forbidden *dnscheck.Result
		for _, dom := range append([]string{c.CommonName}, c.SANDNS...) {
			dom = strings.TrimSpace(dom)
			if dom == "" {
				continue
			}
			server, sErr := dnscheck.Server(settings.DNSServerFor(dom))
			if sErr != nil {
				continue
			}
			if bad := dnscheck.ForbiddenAnyWithAccount(ctx, server, issList, []string{dom}, acc.AccountURL); bad != nil {
				forbidden = bad
				break
			}
		}
		if forbidden != nil {
			s.problem(ctx, super, c, key, "warning", store.Text("msg.alert.caa_blocked", c.CommonName),
				store.Text("msg.alert.caa_blocked_details", forbidden.Args["checked"], forbidden.Args["name"], strings.Join(issList, ", "), forbidden.Args["values"]))
			continue
		}
		s.resolve(ctx, super, c.TenantID, key)
	}
}
