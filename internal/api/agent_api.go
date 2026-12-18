package api

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/monitor"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func (p *Platform) handleAgentPing(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":   "ok",
		"agent_id": r.PathValue("agentID"),
	})
}

func (p *Platform) handleAgentLeaseJobs(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("agentID")
	var hb struct {
		Version   string `json:"version"`
		OSArch    string `json:"os_arch"`
		Container bool   `json:"container"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&hb)
	if v := p.Repo.TouchAgentHeartbeat(agentID, hb.Version, hb.OSArch, hb.Container); v != "" {
		if ag, err := p.Repo.GetAgent(store.AccessScope{IsSuperAdmin: true, Actor: "agent:" + agentID}, agentID); err == nil {
			p.Audit.Record(ag.TenantID, "agent:"+agentID, auth.ExtractRemoteIP(r).String(), "agent.updated", "agent", agentID, map[string]any{"version": v})
			p.Repo.SyncAudit()
		}
	}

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
		Success bool            `json:"success"`
		Message string          `json:"message"`
		Text    *store.I18nText `json:"text"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req)
	if !agentTextAllowed(req.Text) {
		req.Text = nil // the raw message is shown instead
	}

	super := store.AccessScope{IsSuperAdmin: true, Actor: "agent:" + agentID}
	jobMeta, _ := p.Repo.GetAgentJob(super, jobID)
	if err := p.Repo.CompleteAgentJob(agentID, jobID, req.Success, req.Message, req.Text); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	tenantID := ""
	if jobMeta != nil {
		tenantID = jobMeta.TenantID
		if jobMeta.JobType == "tls_probe" && jobMeta.TargetID != "" {
			epScope := store.AccessScope{IsSuperAdmin: true, TenantID: tenantID, Actor: "agent:" + agentID}
			if ep, err := p.Repo.GetEndpoint(epScope, jobMeta.TargetID); err == nil {
				var res *monitor.ProbeResult
				var probeErr string
				if req.Success {
					var decoded monitor.ProbeResult
					if jErr := json.Unmarshal([]byte(req.Message), &decoded); jErr == nil {
						res = &decoded
					} else {
						probeErr = jErr.Error()
					}
				} else {
					probeErr = req.Message
				}
				p.applyEndpointProbeResult(r.Context(), epScope, ep, res, probeErr)
			}
		}
	}
	ip := auth.ExtractRemoteIP(r).String()
	p.Audit.Record(tenantID, "agent:"+agentID, ip, "agent.job_ack", "agent_job", jobID, map[string]any{
		"success": req.Success,
		"message": req.Message,
	})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
}

// agentTextAllowed accepts an outcome text from an agent only as a known deploy message with a few short arguments,
// so an agent cannot put arbitrary catalog texts or large payloads into the UI.
func agentTextAllowed(t *store.I18nText) bool {
	if t == nil || !strings.HasPrefix(t.Key, "msg.deploy.") || !i18n.Has(t.Key) || len(t.Args) > 8 {
		return false
	}
	for _, a := range t.Args {
		if len(a) > 2000 {
			return false
		}
	}
	return true
}

// handleAgentRenewMTLS issues a replacement mTLS client certificate (staged as NextMTLSCertThumbprint)
// so an active agent can seamlessly rotate its client certificate before expiry.
func (p *Platform) handleAgentRenewMTLS(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("agentID")
	ip := auth.ExtractRemoteIP(r).String()
	super := store.AccessScope{IsSuperAdmin: true, Actor: "agent:" + agentID}

	ag, err := p.Repo.GetAgent(super, agentID)
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	if strings.TrimSpace(ag.IssuingCAID) == "" || p.PKI == nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.agent_renew_no_ca")
		return
	}
	if ca, cErr := p.Repo.GetCA(super, ag.IssuingCAID); cErr != nil || ca.Status == "revoked" {
		p.fail(w, r, http.StatusForbidden, "msg.api.agent_auth_failed")
		return
	}

	var csrReq struct {
		CSRPEM string `json:"csr_pem"`
	}
	if dErr := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&csrReq); dErr != nil && !errors.Is(dErr, io.EOF) {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}

	var cert *store.Certificate
	var keyPEM string
	if strings.TrimSpace(csrReq.CSRPEM) != "" {
		cert, err = p.PKI.SignExternalCSR(super, ag.TenantID, ag.IssuingCAID, "Agent mTLS: "+ag.Name, "tls_client", csrReq.CSRPEM, "", "", 365)
		if err != nil {
			p.fail(w, r, http.StatusBadRequest, "msg.api.agent_cert_failed", err)
			return
		}
		cert.ManagedBy = "agent_mtls"
		_ = p.Repo.SaveCertificate(super, cert)
	} else {
		cn := ag.Hostname
		if cn == "" {
			cn = store.NormalizeSlug(ag.Name) + ".agent.intern"
		}
		cert, err = p.PKI.IssueCertificate(super, ag.TenantID, ag.IssuingCAID, "Agent mTLS: "+ag.Name, "tls_client", cn, []string{cn}, nil, "ECDSA-P256", 365)
		if err != nil {
			p.fail(w, r, http.StatusBadRequest, "msg.api.agent_cert_failed", err)
			return
		}
		cert.ManagedBy = "agent_mtls"
		_ = p.Repo.SaveCertificate(super, cert)

		tenant, tErr := p.Repo.GetTenant(super, ag.TenantID)
		if tErr == nil && cert.PrivateKeySealed != nil {
			if rawKey, kErr := p.Vault.OpenTenantSecret(ag.TenantID, tenant.WrappedDEK, "cert_key", cert.ID, cert.PrivateKeySealed); kErr == nil {
				keyPEM = string(rawKey)
				acrypto.ZeroBytes(rawKey)
			}
		}
	}
	caChainPEM := p.agentTrustBundle(cert.ChainPEM)
	if err := p.Repo.SetAgentNextThumbprint(agentID, cert.ThumbprintSHA256); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Audit.Record(ag.TenantID, "agent:"+agentID, ip, "agent.mtls_renewed", "agent", agentID, map[string]string{
		"new_thumbprint": cert.ThumbprintSHA256,
	})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]any{
		"cert_pem":          cert.CertPEM,
		"key_pem":           keyPEM,
		"ca_chain_pem":      caChainPEM,
		"thumbprint_sha256": cert.ThumbprintSHA256,
		"not_after":         cert.NotAfter,
	})
}

// --- Read-Only CRL & OCSP Handlers (:8080) ---

// agentTrustBundle is the agent's ca.crt: the tenant CA chain plus the server certificate file (port 8446 presents the
// server TLS certificate, not the tenant CA) and, if present, the bootstrap CA that issues self-generated server
// certificates. Agents refresh it daily (handleAgentTrustBundle), so renewals reach them in time.
// Switching to a server certificate from another CA still needs a new ca.crt on the agents (see chapter 05).
func (p *Platform) agentTrustBundle(chainPEM string) string {
	if p.Cfg == nil || p.Cfg.TLSCertFile == "" {
		return chainPEM
	}
	out := chainPEM
	for _, f := range []string{p.Cfg.TLSCertFile, filepath.Join(filepath.Dir(p.Cfg.TLSCertFile), "bootstrap-ca.crt")} {
		raw, err := os.ReadFile(f)
		if err != nil || !strings.Contains(string(raw), "BEGIN CERTIFICATE") || strings.Contains(string(raw), "PRIVATE KEY") {
			continue // never hand out a combined cert+key file
		}
		out = strings.TrimSpace(out+"\n"+string(raw)) + "\n"
	}
	return out
}

// handleAgentTrustBundle returns the current trust bundle (withAgentMTLS already checked the client certificate);
// the CA chain is the one of the tenant CA that issued it.
func (p *Platform) handleAgentTrustBundle(w http.ResponseWriter, r *http.Request) {
	leaf := r.TLS.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	_, cas, _, err := p.Repo.LookupAgentIdentity(r.PathValue("agentID"), strings.ToUpper(hex.EncodeToString(sum[:])))
	if err != nil {
		p.fail(w, r, http.StatusForbidden, "msg.api.agent_auth_failed")
		return
	}
	chain := ""
	for _, ca := range cas {
		if blk, _ := pem.Decode([]byte(ca.CertPEM)); blk != nil {
			if c, pErr := x509.ParseCertificate(blk.Bytes); pErr == nil && leaf.CheckSignatureFrom(c) == nil {
				chain = strings.TrimSpace(ca.CertPEM + "\n" + ca.ChainPEM)
				break
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"ca_pem": p.agentTrustBundle(chain)})
}
