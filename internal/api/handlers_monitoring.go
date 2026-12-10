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
	ok, count, err := audit.VerifyChainKeyed(all, p.Audit.MACKey())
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
