package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"

	"github.com/mawi-ch/AutoCert/internal/audit"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// CertBundle übergibt das vollständige Zertifikatspaket im Arbeitsspeicher an einen Konnektor.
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
}

type DeployResult struct {
	ObjectName string    `json:"object_name"`
	Message    string    `json:"message"`
	DeployedAt time.Time `json:"deployed_at"`
	// MessageKey/MessageArgs: übersetzbare Meldung (msg.deploy.…); Text liefert sie in der gewünschten Sprache.
	MessageKey  string `json:"-"`
	MessageArgs []any  `json:"-"`
}

// Text liefert die Erfolgsmeldung in der Sprache lang (ohne Schlüssel: Message unverändert).
func (r *DeployResult) Text(lang i18n.Lang) string {
	if r == nil {
		return ""
	}
	if r.MessageKey != "" {
		return i18n.T(lang, r.MessageKey, r.MessageArgs...)
	}
	return r.Message
}

// TargetConnector definiert das einheitliche Interface für alle Push-Konnektoren
// (identisch ausführbar auf dem zentralen Server UND auf dem Kunden-Site-Relay-Agenten!).
type TargetConnector interface {
	Type() string
	ValidateConfig(cfg json.RawMessage) error
	Deploy(ctx context.Context, bundle CertBundle, cfg json.RawMessage, creds json.RawMessage) (*DeployResult, error)
}

// Engine koordiniert Direct-Push, Agent-Local-Pull und Site-Relay-Deployments.
type Engine struct {
	mu         sync.RWMutex
	connectors map[string]TargetConnector
	repo       *store.Repository
	vault      *acrypto.EnvelopeVault
	audit      *audit.Logger
	// Fallback liefert Connectoren, die nicht fest registriert sind (aktivierte Module, module:<id>).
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

// DeployToTarget rollt das zugewiesene Zertifikat auf ein Zielsystem aus (Direct, Agent-Local oder Site-Relay).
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
	tenant, err := e.repo.GetTenant(scope, target.TenantID)
	if err != nil {
		return nil, err
	}

	var privPEM []byte
	if cert.PrivateKeySealed != nil {
		privPEM, err = e.vault.OpenTenantSecret(target.TenantID, tenant.WrappedDEK, "cert_key", cert.ID, cert.PrivateKeySealed)
		if err != nil {
			return nil, fmt.Errorf("zertifikatsschlüssel konnte nicht entschlüsselt werden: %w", err)
		}
		defer acrypto.ZeroBytes(privPEM)
	}

	var rawCreds []byte
	if target.CredentialsSealed != nil {
		rawCreds, err = e.vault.OpenTenantSecret(target.TenantID, tenant.WrappedDEK, "target_cred", target.ID, target.CredentialsSealed)
		if err != nil {
			return nil, fmt.Errorf("zielsystem-zugangsdaten konnten nicht entschlüsselt werden: %w", err)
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
		FullChainPEM:     cert.CertPEM + cert.ChainPEM,
		PrivateKeyPEM:    string(privPEM),
	}

	// Modus 1: Lokaler Agent (Windows DC, Exchange, NPS, RDS, IIS) ODER Site-Relay in einem anderen Netz (Segment, Filiale, auch ohne VPN)
	if target.ExecutionMode == "agent_local" || target.ExecutionMode == "site_relay" {
		if target.AgentID == "" {
			return nil, i18n.New("msg.deploy.agent_required")
		}
		jobPayload, _ := json.Marshal(map[string]any{
			"target_id":      target.ID,
			"connector_type": target.ConnectorType,
			"execution_mode": target.ExecutionMode,
			"config":         target.ConfigJSON,
			"credentials":    json.RawMessage(emptyJSONObjectIfNil(rawCreds)),
			"bundle":         bundle,
		})
		job := &store.AgentJob{
			TenantID:      target.TenantID,
			AgentID:       target.AgentID,
			JobType:       "deploy_cert",
			ConnectorType: target.ConnectorType,
			PayloadJSON:   jobPayload,
		}
		if err := e.repo.EnqueueAgentJob(scope, job); err != nil {
			return nil, err
		}
		now := time.Now().UTC()
		target.LastDeployStatus = "queued_for_agent:" + job.ID
		_ = e.repo.SaveTarget(scope, target)
		e.audit.Record(target.TenantID, scope.Actor, "internal", "deploy.queued_agent", "target", target.ID, map[string]string{
			"agent_id": target.AgentID,
			"mode":     target.ExecutionMode,
			"cert":     cert.CommonName,
		})
		return &DeployResult{
			ObjectName: job.ID,
			MessageKey: "msg.deploy.ok_agent_queued", MessageArgs: []any{target.AgentID, target.ExecutionMode},
			DeployedAt: now,
		}, nil
	}

	// Modus 2: Direkter Agentless Push (FortiGate, FortiMail, FortiPAM, NetScaler, NGINX/Apache, WinRM, Cloud)
	conn, ok := e.GetConnector(target.ConnectorType)
	if !ok {
		return nil, i18n.New("msg.deploy.no_connector", target.ConnectorType)
	}
	res, err := conn.Deploy(ctx, bundle, target.ConfigJSON, emptyJSONObjectIfNil(rawCreds))
	now := time.Now().UTC()
	target.LastDeployedAt = &now
	if err != nil {
		target.LastDeployStatus = "error: " + err.Error()
		_ = e.repo.SaveTarget(scope, target)
		e.audit.Record(target.TenantID, scope.Actor, "internal", "deploy.failed", "target", target.ID, map[string]string{"error": err.Error()})
		return nil, err
	}

	res.Message = res.Text(i18n.Default)
	target.LastDeployStatus = "ok: " + res.ObjectName
	_ = e.repo.SaveTarget(scope, target)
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
