package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/deploy"
	"github.com/mawi-ch/AutoCert/internal/deploy/winps"
	"github.com/mawi-ch/AutoCert/internal/pki"
)

var ccsNameRe = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// installIISCentralStore writes one PFX per DNS name into the IIS Central Certificate Store folder. IIS finds the
// certificate by file name (www.example.ch.pfx, wildcard _.example.ch.pfx) and opens it with the password configured
// in IIS, so every file uses that password. IIS watches the folder; no binding has to change.
func installIISCentralStore(bundle deploy.CertBundle, rawCfg, rawCreds json.RawMessage) (*deploy.DeployResult, error) {
	var cfg struct {
		CCSPath string `json:"ccs_path"`
	}
	var creds struct {
		PFXPassword string `json:"pfx_password"`
	}
	if err := decodeConfig(rawCfg, &cfg); err != nil {
		return nil, err
	}
	if err := decodeConfig(rawCreds, &creds); err != nil {
		return nil, err
	}
	dir := filepath.Clean(strings.TrimSpace(cfg.CCSPath))
	if !filepath.IsAbs(dir) {
		return nil, errors.New("iis_ccs: the store path must be absolute (C:\\… or \\\\server\\share\\…)")
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("iis_ccs: store folder not reachable: %s", dir)
	}
	if creds.PFXPassword == "" {
		return nil, errors.New("iis_ccs: the PFX password of the Central Certificate Store is required")
	}
	leaf, err := pki.ParseCertPEM(bundle.CertPEM)
	if err != nil {
		return nil, fmt.Errorf("iis_ccs: invalid certificate: %w", err)
	}
	names := leaf.DNSNames
	if len(names) == 0 && leaf.Subject.CommonName != "" {
		names = []string{leaf.Subject.CommonName}
	}
	pfx, err := winps.PFXWithPassword(bundle.CertPEM, bundle.ChainPEM, bundle.PrivateKeyPEM, creds.PFXPassword)
	if err != nil {
		return nil, err
	}
	var written []string
	for _, n := range names {
		n = strings.ToLower(n)
		if !ccsNameRe.MatchString(n) {
			return nil, fmt.Errorf("iis_ccs: DNS name not usable as a file name: %q", n)
		}
		file := strings.Replace(n, "*", "_", 1) + ".pfx"
		if err := writeFileAtomic(dir, file, pfx); err != nil {
			return nil, err
		}
		written = append(written, file)
	}
	if len(written) == 0 {
		return nil, errors.New("iis_ccs: the certificate has no DNS name")
	}
	return &deploy.DeployResult{
		ObjectName: bundle.ThumbprintSHA1,
		MessageKey: "msg.deploy.ok_agent_iis_ccs", MessageArgs: []any{strings.Join(written, ", ")},
		DeployedAt: time.Now().UTC(),
	}, nil
}

// writeFileAtomic replaces dir/name via a temporary file in the same folder, so IIS never reads a half-written PFX.
func writeFileAtomic(dir, name string, data []byte) error {
	tmp, err := os.CreateTemp(dir, ".autocert-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, name))
}
