package api

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func (p *Platform) handleListTenants(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	writeJSON(w, http.StatusOK, scrubTenants(p.Repo.ListTenants(scope)))
}

func (p *Platform) handleCreateTenant(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Slug         string `json:"slug"`
		Name         string `json:"name"`
		ContactEmail string `json:"contact_email"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	t, err := p.Repo.CreateTenant(scope, req.Slug, req.Name, req.ContactEmail)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record(t.ID, claims.Username, r.RemoteAddr, "tenant.created", "tenant", t.ID, map[string]string{"slug": t.Slug})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusCreated, scrubTenant(t))
}
