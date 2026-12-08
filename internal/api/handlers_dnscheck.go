package api

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/dnscheck"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// handleDNSCheck prüft CAA, DNSSEC und Nameserver für einen Namen; mit acme_account_id wird CAA gegen genau diese CA
// bewertet. Die Texte liefert die Oberfläche anhand von code/args.
func (p *Platform) handleDNSCheck(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Domain        string `json:"domain"`
		ACMEAccountID string `json:"acme_account_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	req.Domain = strings.ToLower(strings.TrimSpace(req.Domain))
	if !validHostname(req.Domain, true) {
		p.fail(w, r, http.StatusBadRequest, "msg.api.san_invalid", req.Domain)
		return
	}
	issuer := ""
	if req.ACMEAccountID != "" {
		acc, err := p.Repo.GetACMEAccount(scope, req.ACMEAccountID)
		if err != nil {
			p.failErr(w, r, http.StatusNotFound, err)
			return
		}
		if p.ACMEClient != nil {
			issuer = p.ACMEClient.CAAIssuer(r.Context(), acc.DirectoryURL)
		} else {
			issuer = dnscheck.IssuerForDirectory(acc.DirectoryURL)
		}
	}
	server, err := dnscheck.Server(p.Repo.GetSystemSettings(p.defaultSystemSettings()).DNSServerFor(req.Domain))
	if err != nil {
		p.failErr(w, r, http.StatusServiceUnavailable, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"domain": req.Domain, "issuer": issuer, "results": dnscheck.Run(r.Context(), server, req.Domain, issuer)})
}
