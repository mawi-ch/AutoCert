package api

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/mawi-ch/AutoCert/internal/store"
)

func (p *Platform) handleAgentLeaseJobs(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("agentID")
	var hb struct {
		Version string `json:"version"`
		OSArch  string `json:"os_arch"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&hb)
	p.Repo.TouchAgentHeartbeat(agentID, hb.Version, hb.OSArch)

	jobs := p.Repo.LeaseAgentJobs(agentID)
	if jobs == nil {
		jobs = []*store.AgentJob{}
	}
	writeJSON(w, http.StatusOK, jobs)
}

func (p *Platform) handleAgentAckJob(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("agentID")
	jobID := r.PathValue("jobID")
	var req struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req)
	if err := p.Repo.CompleteAgentJob(agentID, jobID, req.Success, req.Message); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record("", "agent:"+agentID, r.RemoteAddr, "agent.job_ack", "agent_job", jobID, req)
	writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
}

// --- Read-Only CRL & OCSP Handlers (:8080) ---
