package connectors

import (
	"context"
	"encoding/json"
	"strings"

	"time"

	"github.com/mawi-ch/AutoCert/internal/deploy"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/modules"
)

// ModuleConnector runs an activated target system module (directly on the server or on a site-relay agent).
type ModuleConnector struct{ M *modules.Manifest }

// ModuleLookup is the engine fallback for connector types of the form module:<id>.
func ModuleLookup(connectorType string) (deploy.TargetConnector, bool) {
	id, ok := modules.IDFromCode(connectorType)
	if !ok {
		return nil, false
	}
	m, ok := modules.Lookup(modules.KindTarget, id)
	if !ok {
		return nil, false
	}
	return &ModuleConnector{M: m}, true
}

func (c *ModuleConnector) Type() string { return modules.Code(c.M.ID) }

func (c *ModuleConnector) ValidateConfig(cfg json.RawMessage) error {
	v, err := modules.Values(cfg)
	if err != nil {
		return err
	}
	for _, f := range c.M.ConfigFields {
		if f.Required && v[f.Key] == "" {
			return i18n.New("msg.module.exec_field_missing", c.M.ID, f.Key)
		}
	}
	return nil
}

func (c *ModuleConnector) Deploy(ctx context.Context, b deploy.CertBundle, cfg json.RawMessage, creds json.RawMessage) (*deploy.DeployResult, error) {
	cfgV, err := modules.Values(cfg)
	if err != nil {
		return nil, err
	}
	credV, err := modules.Values(creds)
	if err != nil {
		return nil, err
	}
	if err := c.M.CheckRequired(credV, cfgV); err != nil {
		return nil, err
	}
	cert := map[string]string{"pem": b.CertPEM, "chain": b.ChainPEM, "fullchain": b.FullChainPEM, "name": b.CertName,
		"slug": modules.Slug(b.CertName), "cn": b.CommonName, "serial": b.SerialNumber, "sha256": b.ThumbprintSHA256, "sha1": b.ThumbprintSHA1}
	if c.M.NeedsPrivateKey {
		cert["key"] = b.PrivateKeyPEM
		cert["fullchain_key"] = strings.TrimRight(b.FullChainPEM, "\n") + "\n" + b.PrivateKeyPEM
	}
	if _, err := c.M.Run(ctx, "deploy", modules.Vars{"cfg": cfgV, "cred": credV, "cert": cert}); err != nil {
		return nil, err
	}
	return &deploy.DeployResult{ObjectName: b.CertName, Message: c.M.Name + " " + c.M.Version, DeployedAt: time.Now().UTC()}, nil
}
