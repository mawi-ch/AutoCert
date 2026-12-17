package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/monitor"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func (p *Platform) handleMonitoringSummary(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	writeJSON(w, http.StatusOK, monitor.BuildMonitoringSummary(p.Repo, scope))
}

func (p *Platform) handlePrometheusMetrics(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	sum := monitor.BuildMonitoringSummary(p.Repo, scope)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = w.Write([]byte(monitor.RenderPrometheusMetrics(sum)))
}

func (p *Platform) handleLiveProbe(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Host               string `json:"host"`
		Port               int    `json:"port"`
		Protocol           string `json:"protocol"`
		SNI                string `json:"sni"`
		ExpectedThumbprint string `json:"expected_thumbprint"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	res, err := monitor.ProbeEndpoint(r.Context(), req.Host, req.Port, req.Protocol, req.SNI, req.ExpectedThumbprint)
	if err != nil {
		_, _ = p.Alerts.ReportProblem(r.Context(), scope, scope.TenantID, fmt.Sprintf("probe:%s:%d", req.Host, req.Port), "critical", store.Text("msg.alert.endpoint_unreachable", req.Host), store.Text("msg.alert.error", err.Error()))
		writeJSON(w, http.StatusOK, map[string]any{"probe": res, "error": err.Error()})
		return
	}
	if res.HealthState == "critical" {
		_, _ = p.Alerts.ReportProblem(r.Context(), scope, scope.TenantID, fmt.Sprintf("probe:%s:%d", req.Host, req.Port), "critical", store.Text("msg.alert.endpoint_critical", req.Host), store.Text("msg.alert.endpoint_critical_details", strconv.Itoa(res.DaysRemaining), strconv.FormatBool(res.ThumbprintMatches)))
	} else {
		p.Alerts.ReportRecovery(r.Context(), scope, scope.TenantID, fmt.Sprintf("probe:%s:%d", req.Host, req.Port))
	}
	writeJSON(w, http.StatusOK, res)
}

func (p *Platform) handleListAudit(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	writeJSON(w, http.StatusOK, p.Audit.List(scope.TenantID, scope.IsSuperAdmin, 200))
}

func (p *Platform) handleVerifyAudit(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	all := p.Audit.All()
	ok, count, err := p.Audit.Verify()
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	}
	if corruptErr := p.Repo.AuditIntegrityError(); corruptErr != "" {
		ok = false
		errMsg = corruptErr
	}
	if !scope.IsSuperAdmin {
		tenantCount := int64(0)
		for _, e := range all {
			if e.TenantID == scope.TenantID {
				tenantCount++
			}
		}
		count = tenantCount
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":            ok,
		"verified_entries": count,
		"error":            errMsg,
		"verified_at":      time.Now().UTC(),
	})
}

// --- Enrollment / Agent Handlers (Agent-Port :8446) ---

// auditArchive is the export file of archived audit entries. With the previous checkpoint (nil: from the genesis)
// the file can be verified on its own; checkpoints of consecutive files link them into one chain.
type auditArchive struct {
	Format     string            `json:"format"`
	Checkpoint *audit.Checkpoint `json:"checkpoint,omitempty"`
	Entries    []audit.Entry     `json:"entries"`
}

// handleExportAuditArchive returns the entries older than ?before= (date, UTC) for archiving; the newest
// entry always stays. Changes nothing: handleArchiveAudit removes the entries once the file was saved.
func (p *Platform) handleExportAuditArchive(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	if !scope.IsSuperAdmin {
		p.fail(w, r, http.StatusForbidden, "msg.api.superadmin_only")
		return
	}
	before, err := time.Parse("2006-01-02", r.URL.Query().Get("before"))
	if err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.audit_archive_date_invalid")
		return
	}
	all := p.Audit.All()
	n := 0
	for n < len(all)-1 && all[n].OccurredAt.Before(before) {
		n++
	}
	if n == 0 {
		p.fail(w, r, http.StatusBadRequest, "msg.api.audit_archive_nothing")
		return
	}
	last := all[n-1]
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="autocert-audit-%d-%d.json"`, all[0].Seq, last.Seq))
	writeJSON(w, http.StatusOK, auditArchive{Format: "autocert-audit-archive/v1", Checkpoint: p.Audit.Checkpoint(), Entries: all[:n]})
}

// handleArchiveAudit removes the entries up to up_to_seq. entry_hash must be the hash of that entry, taken from
// the export file: it proves the caller saved the export before anything is deleted.
func (p *Platform) handleArchiveAudit(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	if !scope.IsSuperAdmin {
		p.fail(w, r, http.StatusForbidden, "msg.api.superadmin_only")
		return
	}
	var req struct {
		UpToSeq         int64  `json:"up_to_seq"`
		EntryHash       string `json:"entry_hash"`
		CurrentPassword string `json:"current_password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	all := p.Audit.All()
	i := -1
	if len(all) > 0 {
		i = int(req.UpToSeq - all[0].Seq)
	}
	if i < 0 || i >= len(all)-1 || all[i].EntryHash != req.EntryHash {
		p.fail(w, r, http.StatusBadRequest, "msg.api.audit_archive_mismatch")
		return
	}
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil {
		p.fail(w, r, http.StatusNotFound, "msg.api.user_not_found")
		return
	}
	// Removing audit evidence needs the password again, not only a (possibly stolen) session.
	if !p.verifyCurrentPassword(w, r, claims, u, req.CurrentPassword, "audit.archive_failed", "msg.api.current_password_wrong") {
		return
	}
	archived, err := p.Repo.ArchiveAudit(req.UpToSeq)
	if err != nil {
		p.failErr(w, r, http.StatusConflict, err)
		return
	}
	p.Audit.Record("", claims.Username, r.RemoteAddr, "audit.archived", "audit", strconv.FormatInt(req.UpToSeq, 10), map[string]any{
		"entries": len(archived), "entry_hash": req.EntryHash,
	})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]int{"archived": len(archived)})
}
