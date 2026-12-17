package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/modules"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// CertBundle passes the complete certificate package in memory to a connector.
type CertBundle struct {
	CertID           string `json:"cert_id"`
	CertName         string `json:"cert_name"`
	CommonName       string `json:"common_name"`
	SerialNumber     string `json:"serial_number"`
	ThumbprintSHA256 string `json:"thumbprint_sha256"`
	ThumbprintSHA1   string `json:"thumbprint_sha1"`
	CertPEM          string `json:"cert_pem"`
	ChainPEM         string `json:"chain_pem"`
	FullChainPEM     string `json:"fullchain_pem"`
	PrivateKeyPEM    string `json:"private_key_pem"`
	// PreviousThumbprintSHA1 is the certificate this target had before, if it differs (Windows store cleanup, NPS).
	PreviousThumbprintSHA1 string `json:"previous_thumbprint_sha1,omitempty"`
}

type DeployResult struct {
	ObjectName string    `json:"object_name"`
	Message    string    `json:"message"`
	DeployedAt time.Time `json:"deployed_at"`
	// MessageKey/MessageArgs: translatable message (msg.deploy.…); Text returns it in the requested language.
	MessageKey  string `json:"-"`
	MessageArgs []any  `json:"-"`
}

// Text returns the success message in the language lang (without a key: Message unchanged).
func (r *DeployResult) Text(lang i18n.Lang) string {
	if r == nil {
		return ""
	}
	if r.MessageKey != "" {
		return i18n.T(lang, r.MessageKey, r.MessageArgs...)
	}
	return r.Message
}

// I18nText stores the success message translatable (raw Message when the connector sets no key).
func (r *DeployResult) I18nText() store.I18nText {
	return store.MessageText(r.MessageKey, r.MessageArgs, r.Message)
}

// TargetConnector defines the common interface for all push connectors
// (runs identically on the central server AND on the customer's site relay agent!).
type TargetConnector interface {
	Type() string
	ValidateConfig(cfg json.RawMessage) error
	Deploy(ctx context.Context, bundle CertBundle, cfg json.RawMessage, creds json.RawMessage) (*DeployResult, error)
}

// Engine coordinates direct push, agent local pull and site relay deployments.
type Engine struct {
	mu         sync.RWMutex
	connectors map[string]TargetConnector
	repo       *store.Repository
	vault      *acrypto.EnvelopeVault
	audit      *audit.Logger
	// Fallback returns connectors that are not registered statically (activated modules, module:<id>).
	Fallback func(connectorType string) (TargetConnector, bool)
}

func NewEngine(repo *store.Repository, vault *acrypto.EnvelopeVault, auditLog *audit.Logger) *Engine {
	return &Engine{
		connectors: make(map[string]TargetConnector),
		repo:       repo,
		vault:      vault,
		audit:      auditLog,
	}
}

func (e *Engine) Register(c TargetConnector) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.connectors[c.Type()] = c
}

func (e *Engine) GetConnector(connectorType string) (TargetConnector, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	c, ok := e.connectors[connectorType]
	if !ok && e.Fallback != nil {
		return e.Fallback(connectorType)
	}
	return c, ok
}

// DeployToTarget deploys the assigned certificate to a target system (direct, agent local or site relay).
func (e *Engine) DeployToTarget(ctx context.Context, scope store.AccessScope, targetID string) (*DeployResult, error) {
	target, err := e.repo.GetTarget(scope, targetID)
	if err != nil {
		return nil, err
	}
	if target.AssignedCertID == "" {
		return nil, i18n.New("msg.deploy.no_cert_assigned")
	}
	cert, err := e.repo.GetCertificate(scope, target.AssignedCertID)
	if err != nil {
		return nil, err
	}
	if cert.TenantID != target.TenantID {
		return nil, store.ErrTenantAccessDenied
	}
	tenant, err := e.repo.GetTenant(scope, target.TenantID)
	if err != nil {
		return nil, err
	}

	var privPEM []byte
	if cert.PrivateKeySealed != nil {
		privPEM, err = e.vault.OpenTenantSecret(target.TenantID, tenant.WrappedDEK, "cert_key", cert.ID, cert.PrivateKeySealed)
		if err != nil {
			return nil, fmt.Errorf("certificate key could not be decrypted: %w", err)
		}
		defer acrypto.ZeroBytes(privPEM)
	}

	var rawCreds []byte
	if target.CredentialsSealed != nil {
		rawCreds, err = e.vault.OpenTenantSecret(target.TenantID, tenant.WrappedDEK, "target_cred", target.ID, target.CredentialsSealed)
		if err != nil {
			return nil, fmt.Errorf("target system credentials could not be decrypted: %w", err)
		}
		defer acrypto.ZeroBytes(rawCreds)
	}

	bundle := CertBundle{
		CertID:           cert.ID,
		CertName:         cert.Name,
		CommonName:       cert.CommonName,
		SerialNumber:     cert.SerialNumber,
		ThumbprintSHA256: cert.ThumbprintSHA256,
		ThumbprintSHA1:   cert.ThumbprintSHA1,
		CertPEM:          cert.CertPEM,
		ChainPEM:         cert.ChainPEM,
		FullChainPEM:     strings.TrimRight(cert.CertPEM, "\r\n") + "\n" + strings.TrimLeft(cert.ChainPEM, "\r\n"),
		PrivateKeyPEM:    string(privPEM),
	}
	if !strings.EqualFold(target.DeployedThumbprint, cert.ThumbprintSHA1) {
		bundle.PreviousThumbprintSHA1 = target.DeployedThumbprint
	}

	// Mode 1: local agent (Windows DC, Exchange, NPS, RDS, IIS) OR site relay in another network (segment, branch, also without VPN)
	if target.ExecutionMode == "agent_local" || target.ExecutionMode == "site_relay" {
		if target.AgentID == "" {
			return nil, i18n.New("msg.deploy.agent_required")
		}
		payload := map[string]any{
			"target_id":      target.ID,
			"connector_type": target.ConnectorType,
			"execution_mode": target.ExecutionMode,
			"config":         target.ConfigJSON,
			"credentials":    json.RawMessage(emptyJSONObjectIfNil(rawCreds)),
			"bundle":         bundle,
		}
		// Modules run on the agent too: it receives the approved module.json with the (sealed) job.
		if id, isModule := modules.IDFromCode(target.ConnectorType); isModule {
			m, ok := modules.Lookup(modules.KindTarget, id)
			if !ok {
				return nil, i18n.New("msg.deploy.no_connector", target.ConnectorType)
			}
			payload["module_manifest"] = m.Raw()
		}
		jobPayload, _ := json.Marshal(payload)
		job := &store.AgentJob{
			TenantID:      target.TenantID,
			AgentID:       target.AgentID,
			JobType:       "deploy_cert",
			ConnectorType: target.ConnectorType,
			CertID:        cert.ID,
			PayloadJSON:   jobPayload,
		}
		if err := e.repo.EnqueueAgentJob(scope, job); err != nil {
			return nil, err
		}
		now := time.Now().UTC()
		target.LastDeployStatus, target.LastDeployText = "queued_for_agent:"+job.ID, nil
		_ = e.repo.SaveTarget(scope, target)
		e.repo.RecordCertEvent(cert.TenantID, cert.ID, "deploy_queued", map[string]string{"target": target.Name})
		e.audit.Record(target.TenantID, scope.Actor, "internal", "deploy.queued_agent", "target", target.ID, map[string]string{
			"agent_id": target.AgentID,
			"mode":     target.ExecutionMode,
			"cert":     cert.CommonName,
		})
		// Users know the agent by name; the ID stays in the audit entry above.
		agentName := target.AgentID
		if a, err := e.repo.GetAgent(scope, target.AgentID); err == nil && a.Name != "" {
			agentName = a.Name
		}
		return &DeployResult{
			ObjectName: job.ID,
			MessageKey: "msg.deploy.ok_agent_queued", MessageArgs: []any{agentName},
			DeployedAt: now,
		}, nil
	}

	// Mode 2: direct agentless push (built-in connectors and modules)
	conn, ok := e.GetConnector(target.ConnectorType)
	if !ok {
		return nil, i18n.New("msg.deploy.no_connector", target.ConnectorType)
	}
	res, err := conn.Deploy(ctx, bundle, target.ConfigJSON, emptyJSONObjectIfNil(rawCreds))
	now := time.Now().UTC()
	target.LastDeployedAt = &now
	if err != nil {
		text := store.StatusText(err)
		target.LastDeployStatus, target.LastDeployText = "error", &text
		target.DeployFailCount++
		_ = e.repo.SaveTarget(scope, target)
		e.repo.RecordCertEvent(cert.TenantID, cert.ID, "deploy_failed", map[string]string{"target": target.Name, "error": err.Error()})
		e.audit.Record(target.TenantID, scope.Actor, "internal", "deploy.failed", "target", target.ID, map[string]string{"error": err.Error()})
		return nil, err
	}

	res.Message = res.Text(i18n.Default)
	text := res.I18nText()
	target.LastDeployStatus, target.LastDeployText = "ok", &text
	target.DeployedCertID, target.DeployedThumbprint, target.DeployFailCount = cert.ID, cert.ThumbprintSHA1, 0
	_ = e.repo.SaveTarget(scope, target)
	e.repo.RecordCertEvent(cert.TenantID, cert.ID, "deployed", map[string]string{"target": target.Name})
	e.audit.Record(target.TenantID, scope.Actor, "internal", "deploy.succeeded", "target", target.ID, map[string]string{
		"connector": target.ConnectorType,
		"object":    res.ObjectName,
	})
	return res, nil
}

func emptyJSONObjectIfNil(b []byte) []byte {
	if len(b) == 0 {
		return []byte("{}")
	}
	return b
}
