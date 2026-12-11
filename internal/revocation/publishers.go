package revocation

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/netguard"
	"github.com/mawi-ch/AutoCert/internal/sshutil"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// PublisherDispatcher automatically distributes newly created revocation lists (DER, PEM, JSON, CSV) to third-party systems
// (either directly from the AutoCert server or via the job queue through the site relay agent in the other network).
type PublisherDispatcher struct {
	repo  *store.Repository
	vault *acrypto.EnvelopeVault
}

func NewPublisherDispatcher(repo *store.Repository, vault *acrypto.EnvelopeVault) *PublisherDispatcher {
	return &PublisherDispatcher{repo: repo, vault: vault}
}

// PublishAll runs all active CRL publishers of a CA.
func (d *PublisherDispatcher) PublishAll(ctx context.Context, scope store.AccessScope, caID string, bundle *CRLBundle) []error {
	pubs := d.repo.ListPublishersByCA(scope, caID)
	var errs []error

	for _, pub := range pubs {
		if !pub.Enabled {
			continue
		}
		var err error
		queuedJobID := ""
		if pub.RelayAgentID != "" {
			ag, aErr := d.repo.GetAgent(scope, pub.RelayAgentID)
			if aErr != nil || !ag.IsSiteRelay {
				err = errors.New("CRL relay requires an active agent with site-relay capability")
			} else {
				// Other network without inbound ports: hand over to the site relay agent!
				queuedJobID = store.NewUUID()
				cfgForJob := d.mergedPublisherConfig(pub)
				payload, _ := json.Marshal(map[string]any{
					"publisher_id":   pub.ID,
					"publisher_type": pub.PublisherType,
					"config":         cfgForJob,
					"ca_slug":        bundle.CASlug,
					"crl_der_b64":    base64.StdEncoding.EncodeToString(bundle.DER),
					"crl_pem":        string(bundle.PEM),
					"crl_json":       string(bundle.JSON),
					"crl_csv":        string(bundle.CSV),
				})
				err = d.repo.EnqueueAgentJob(scope, &store.AgentJob{
					ID:            queuedJobID,
					TenantID:      pub.TenantID,
					AgentID:       pub.RelayAgentID,
					TargetID:      pub.ID,
					JobType:       "publish_crl",
					ConnectorType: pub.PublisherType,
					PayloadJSON:   payload,
				})
			}
		} else {
			err = d.ExecuteDirect(ctx, pub, bundle)
		}

		now := time.Now().UTC()
		pub.LastPublishedAt = &now
		switch {
		case err != nil:
			pub.LastStatus = "error: " + err.Error()
			errs = append(errs, fmt.Errorf("publisher %s (%s): %w", pub.Name, pub.PublisherType, err))
		case queuedJobID != "":
			pub.LastStatus = "queued_for_agent:" + queuedJobID
		default:
			pub.LastStatus = "ok"
		}
		_ = d.repo.SavePublisher(scope, pub)
	}
	return errs
}

// ExecuteDirect performs the actual transfer of a revocation list to a third-party system.
func (d *PublisherDispatcher) ExecuteDirect(ctx context.Context, pub *store.CRLPublisher, bundle *CRLBundle) error {
	return d.execute(ctx, pub, bundle, false)
}

// ExecuteRelayJob runs a CRL publisher job on behalf of a site-relay agent (disallows server-local key paths and enforces CRL path bounds).
func (d *PublisherDispatcher) ExecuteRelayJob(ctx context.Context, pub *store.CRLPublisher, bundle *CRLBundle) error {
	return d.execute(ctx, pub, bundle, true)
}

func (d *PublisherDispatcher) execute(ctx context.Context, pub *store.CRLPublisher, bundle *CRLBundle, agentMode bool) error {
	secrets, err := d.openPublisherSecrets(pub)
	if err != nil {
		return err
	}
	switch pub.PublisherType {
	case "smb_share":
		return publishToFileOrSMBShare(pub.ConfigJSON, bundle, agentMode)
	case "webhook_rest":
		return d.publishViaWebhookREST(ctx, pub, secrets, bundle)
	case "s3_blob":
		return d.publishViaS3Put(ctx, pub, secrets, bundle)
	case "sftp_scp":
		return publishViaSCP(ctx, pub.ConfigJSON, secrets, bundle, agentMode)
	case "ad_ldap_cdp":
		return d.publishViaADLDAPCDP(ctx, pub, secrets, bundle)
	default:
		return fmt.Errorf("unknown CRL publisher type: %s", pub.PublisherType)
	}
}

func (d *PublisherDispatcher) openPublisherSecrets(pub *store.CRLPublisher) (map[string]string, error) {
	if pub == nil || pub.CredentialsSealed == nil || d.vault == nil || d.repo == nil {
		return nil, nil
	}
	tenant, err := d.repo.GetTenant(store.AccessScope{IsSuperAdmin: true, TenantID: pub.TenantID}, pub.TenantID)
	if err != nil {
		return nil, err
	}
	plain, err := d.vault.OpenTenantSecret(pub.TenantID, tenant.WrappedDEK, "pub_cred", pub.ID, pub.CredentialsSealed)
	if err != nil {
		return nil, err
	}
	defer acrypto.ZeroBytes(plain)
	var m map[string]string
	if err := json.Unmarshal(plain, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func (d *PublisherDispatcher) mergedPublisherConfig(pub *store.CRLPublisher) json.RawMessage {
	secrets, err := d.openPublisherSecrets(pub)
	if err != nil || len(secrets) == 0 {
		return pub.ConfigJSON
	}
	cfg := map[string]any{}
	if len(pub.ConfigJSON) > 0 {
		_ = json.Unmarshal(pub.ConfigJSON, &cfg)
	}
	for k, v := range secrets {
		cfg[k] = v
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return pub.ConfigJSON
	}
	return b
}

func allowedAgentCRLDir(dir string) bool {
	clean := filepath.Clean(dir)
	for _, seg := range strings.FieldsFunc(dir, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return false
		}
	}
	if runtime.GOOS == "windows" && strings.HasPrefix(clean, `\\`) {
		parts := strings.Split(strings.TrimPrefix(clean, `\\`), `\`)
		return len(parts) >= 2 && parts[0] != "" && parts[1] != ""
	}
	allowed := []string{"/var/www", "/srv", "/var/lib/autocert", "/etc/autocert", "/opt/autocert"}
	if os.Getenv("AUTOCERT_AGENT_CONTAINER") == "1" {
		allowed = append(allowed, "/certs")
	}
	if extra := strings.TrimSpace(os.Getenv("AUTOCERT_AGENT_CRL_DIRS")); extra != "" {
		for _, p := range strings.Split(extra, ",") {
			if p = strings.TrimSpace(p); p != "" && filepath.IsAbs(p) {
				allowed = append(allowed, filepath.Clean(p))
			}
		}
	}
	for _, base := range allowed {
		rel, err := filepath.Rel(base, clean)
		if err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))) {
			return true
		}
	}
	return false
}

// 1. SMB / UNC / local web server share (atomic temp write + rename)
func publishToFileOrSMBShare(rawCfg json.RawMessage, bundle *CRLBundle, agentMode bool) error {
	var cfg struct {
		TargetDir string `json:"target_dir"` // e.g. \\dc01.intern.lan\PKI\CRL or /var/www/crl
	}
	if err := json.Unmarshal(rawCfg, &cfg); err != nil || strings.TrimSpace(cfg.TargetDir) == "" {
		return errors.New("smb_share requires target_dir")
	}
	if agentMode && !allowedAgentCRLDir(cfg.TargetDir) {
		return fmt.Errorf("smb_share agent target_dir outside allowed CRL directories: %s", cfg.TargetDir)
	}
	if err := os.MkdirAll(cfg.TargetDir, 0o755); err != nil {
		return err
	}
	files := map[string][]byte{
		bundle.CASlug + ".crl":      bundle.DER,
		bundle.CASlug + ".crl.pem":  bundle.PEM,
		bundle.CASlug + ".crl.json": bundle.JSON,
		bundle.CASlug + ".crl.csv":  bundle.CSV,
	}
	for name, content := range files {
		dest := filepath.Join(cfg.TargetDir, name)
		if fi, err := os.Lstat(dest); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("smb_share refuses symlink target: %s", dest)
		}
		tmp := dest + ".tmp"
		if err := os.WriteFile(tmp, content, 0o644); err != nil {
			return err
		}
		if err := os.Rename(tmp, dest); err != nil {
			return err
		}
	}
	return nil
}

// 2. REST / webhook publisher (HMAC-SHA256 signed)
func (d *PublisherDispatcher) publishViaWebhookREST(ctx context.Context, pub *store.CRLPublisher, secrets map[string]string, bundle *CRLBundle) error {
	var cfg struct {
		URL    string `json:"url"`
		Secret string `json:"hmac_secret"`
	}
	if err := json.Unmarshal(pub.ConfigJSON, &cfg); err != nil || cfg.URL == "" {
		return errors.New("webhook_rest requires url")
	}
	if s := secrets["hmac_secret"]; s != "" {
		cfg.Secret = s
	} else if s := secrets["secret"]; s != "" && cfg.Secret == "" {
		cfg.Secret = s
	}
	body, err := json.Marshal(map[string]any{
		"ca_slug":     bundle.CASlug,
		"crl_number":  bundle.CRLNumber,
		"this_update": bundle.ThisUpdate,
		"next_update": bundle.NextUpdate,
		"der_base64":  base64.StdEncoding.EncodeToString(bundle.DER),
		"pem":         string(bundle.PEM),
		"json_list":   json.RawMessage(bundle.JSON),
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if cfg.Secret != "" {
		mac := hmac.New(sha256.New, []byte(cfg.Secret))
		mac.Write(body)
		req.Header.Set("X-AutoCert-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy:       netguard.Proxy(netguard.Options{BlockLoopback: true}),
			DialContext: netguard.Dialer(15*time.Second, netguard.Options{BlockLoopback: true}).DialContext,
		},
		CheckRedirect: netguard.NoRedirects,
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook responded with HTTP %d", resp.StatusCode)
	}
	return nil
}

// 3. S3 / Azure Blob presigned PUT upload (AWS Signature V4 compatible)
func (d *PublisherDispatcher) publishViaS3Put(ctx context.Context, pub *store.CRLPublisher, secrets map[string]string, bundle *CRLBundle) error {
	var cfg struct {
		EndpointURL string `json:"endpoint_url"` // e.g. https://s3.eu-central-1.amazonaws.com/pki-bucket/subca.crl
		BearerToken string `json:"bearer_or_sas_token,omitempty"`
	}
	if err := json.Unmarshal(pub.ConfigJSON, &cfg); err != nil || cfg.EndpointURL == "" {
		return errors.New("s3_blob requires endpoint_url")
	}
	if t := secrets["bearer_or_sas_token"]; t != "" {
		cfg.BearerToken = t
	} else if t := secrets["token"]; t != "" && cfg.BearerToken == "" {
		cfg.BearerToken = t
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, cfg.EndpointURL, bytes.NewReader(bundle.DER))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/pkix-crl")
	if cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.BearerToken)
	}
	client := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			Proxy:       netguard.Proxy(netguard.Options{BlockLoopback: true}),
			DialContext: netguard.Dialer(15*time.Second, netguard.Options{BlockLoopback: true}).DialContext,
		},
		CheckRedirect: netguard.NoRedirects,
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("object storage upload failed (HTTP %d)", resp.StatusCode)
	}
	return nil
}

// 4. Native SFTP/SSH file upload to a DMZ/web server (works inside distroless containers)
func publishViaSCP(ctx context.Context, rawCfg json.RawMessage, secrets map[string]string, bundle *CRLBundle, agentMode bool) error {
	var cfg struct {
		Host               string `json:"host"`
		Port               int    `json:"port"`
		User               string `json:"user"`
		KeyPath            string `json:"ssh_key_path"`
		SSHPrivateKey      string `json:"ssh_private_key,omitempty"`
		RemotePath         string `json:"remote_path"`
		HostKeyFingerprint string `json:"host_key_fingerprint,omitempty"`
	}
	if err := json.Unmarshal(rawCfg, &cfg); err != nil || cfg.Host == "" || cfg.RemotePath == "" {
		return errors.New("sftp_scp requires host and remote_path")
	}
	if cfg.Port == 0 {
		cfg.Port = 22
	}
	if cfg.User == "" {
		cfg.User = "autocert"
	}
	if agentMode && strings.TrimSpace(cfg.KeyPath) != "" {
		return errors.New("sftp_scp in site-relay mode does not permit local ssh_key_path; configure ssh_private_key")
	}
	privKey := secrets["ssh_private_key"]
	if privKey == "" {
		privKey = cfg.SSHPrivateKey
	}
	if privKey == "" && cfg.KeyPath != "" {
		rawKey, err := os.ReadFile(cfg.KeyPath)
		if err != nil {
			return fmt.Errorf("sftp_scp key read failed: %w", err)
		}
		privKey = string(rawKey)
	}
	if strings.TrimSpace(privKey) == "" {
		return errors.New("sftp_scp requires ssh_private_key")
	}
	return sshutil.UploadFile(ctx, sshutil.ClientConfig{
		User:               cfg.User,
		Host:               cfg.Host,
		Port:               cfg.Port,
		PrivateKeyPEM:      privKey,
		HostKeyFingerprint: cfg.HostKeyFingerprint,
	}, cfg.RemotePath, bundle.DER, 0o644)
}

// 5. Active Directory LDAP CRL distribution point (LDAPS modify on certificateRevocationList;binary)
func (d *PublisherDispatcher) publishViaADLDAPCDP(ctx context.Context, pub *store.CRLPublisher, secrets map[string]string, bundle *CRLBundle) error {
	var cfg struct {
		LDAPSHostPort string `json:"ldaps_host_port"` // e.g. dc01.intern.lan:636
		BindDN        string `json:"bind_dn"`
		BindPassword  string `json:"bind_password"`
		CDPDN         string `json:"cdp_dn"` // CN=SubCA,CN=Server,CN=CDP,CN=Public Key Services,CN=Services,CN=Configuration,DC=...
	}
	if err := json.Unmarshal(pub.ConfigJSON, &cfg); err != nil || cfg.LDAPSHostPort == "" || cfg.CDPDN == "" {
		return errors.New("ad_ldap_cdp requires ldaps_host_port and cdp_dn")
	}
	if pw := secrets["bind_password"]; pw != "" {
		cfg.BindPassword = pw
	} else if pw := secrets["password"]; pw != "" && cfg.BindPassword == "" {
		cfg.BindPassword = pw
	}
	host, _, _ := net.SplitHostPort(cfg.LDAPSHostPort)
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: netguard.Control(netguard.Options{BlockLoopback: true})}
	if dl, ok := ctx.Deadline(); ok {
		dialer.Deadline = dl
	}
	conn, err := tls.DialWithDialer(dialer, "tcp", cfg.LDAPSHostPort, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: host,
	})
	if err != nil {
		return fmt.Errorf("AD LDAPS CDP connection failed: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// LDAPv3 simple bind, then modify replace (certificateRevocationList;binary); both answers are checked.
	return ldapBindAndModifyCRL(conn, cfg.BindDN, cfg.BindPassword, cfg.CDPDN, bundle.DER)
}

// ldapBindAndModifyCRL runs a simple bind (message 1) and the CRL modify (message 2) over an LDAP connection.
func ldapBindAndModifyCRL(rw io.ReadWriter, bindDN, bindPassword, cdpDN string, crlDER []byte) error {
	if _, err := rw.Write(buildLDAPSimpleBind(1, bindDN, bindPassword)); err != nil {
		return err
	}
	if err := readLDAPResult(rw, 1, 1); err != nil {
		return fmt.Errorf("AD LDAPS CDP bind failed: %w", err)
	}
	if _, err := rw.Write(buildLDAPModifyCRL(2, cdpDN, crlDER)); err != nil {
		return err
	}
	if err := readLDAPResult(rw, 2, 7); err != nil {
		return fmt.Errorf("AD LDAPS CDP modify failed: %w", err)
	}
	return nil
}

// buildLDAPSimpleBind encodes a BindRequest (version 3, simple authentication).
func buildLDAPSimpleBind(msgID int, dn, password string) []byte {
	idBytes, _ := asn1.Marshal(msgID)
	version, _ := asn1.Marshal(3)
	name, _ := asn1.Marshal([]byte(dn))
	simple := append([]byte{0x80}, encodeBERLengthAndBody([]byte(password))...) // [0] simple
	bind := append([]byte{0x60}, encodeBERLengthAndBody(append(append(version, name...), simple...))...)
	return append([]byte{0x30}, encodeBERLengthAndBody(append(idBytes, bind...))...)
}

// readLDAPResult reads one LDAPMessage and checks message ID, response tag (application number) and resultCode 0.
func readLDAPResult(r io.Reader, msgID, appTag int) error {
	msg, err := readBERElement(r)
	if err != nil {
		return err
	}
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(msg, &outer); err != nil || outer.Tag != asn1.TagSequence {
		return errors.New("invalid LDAP response")
	}
	var id int
	rest, err := asn1.Unmarshal(outer.Bytes, &id)
	if err != nil || id != msgID {
		return fmt.Errorf("unexpected LDAP message id %d", id)
	}
	var op asn1.RawValue
	if _, err := asn1.Unmarshal(rest, &op); err != nil || op.Class != asn1.ClassApplication || op.Tag != appTag {
		return errors.New("unexpected LDAP response type")
	}
	var code asn1.Enumerated
	rest, err = asn1.Unmarshal(op.Bytes, &code)
	if err != nil {
		return errors.New("invalid LDAP result")
	}
	if code != 0 {
		var matched, diag []byte
		if rest, err = asn1.Unmarshal(rest, &matched); err == nil {
			_, _ = asn1.Unmarshal(rest, &diag)
		}
		return fmt.Errorf("LDAP result %d: %s", code, strings.TrimSpace(string(diag)))
	}
	return nil
}

// readBERElement reads one complete BER element (definite length, at most 64 KiB).
func readBERElement(r io.Reader) ([]byte, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	length := int(head[1])
	if head[1]&0x80 != 0 {
		n := int(head[1] & 0x7f)
		if n == 0 || n > 3 {
			return nil, errors.New("unsupported LDAP length")
		}
		lb := make([]byte, n)
		if _, err := io.ReadFull(r, lb); err != nil {
			return nil, err
		}
		head = append(head, lb...)
		length = 0
		for _, b := range lb {
			length = length<<8 | int(b)
		}
	}
	if length > 64<<10 {
		return nil, errors.New("LDAP response too large")
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return append(head, body...), nil
}

func buildLDAPModifyCRL(msgID int, dn string, crlDER []byte) []byte {
	idBytes, _ := asn1.Marshal(msgID)
	dnBytes, _ := asn1.Marshal([]byte(dn))
	opReplace := []byte{0x0a, 0x01, 0x02} // ENUMERATED 2 (replace)
	attrType, _ := asn1.Marshal([]byte("certificateRevocationList;binary"))
	valOctet, _ := asn1.Marshal(crlDER)
	valSet := append([]byte{0x31}, encodeBERLengthAndBody(valOctet)...)
	partialAttr := append([]byte{0x30}, encodeBERLengthAndBody(append(attrType, valSet...))...)
	changeSeq := append([]byte{0x30}, encodeBERLengthAndBody(append(opReplace, partialAttr...))...)
	changesSeq := append([]byte{0x30}, encodeBERLengthAndBody(changeSeq)...)
	modBody := append(dnBytes, changesSeq...)
	modApp := append([]byte{0x66}, encodeBERLengthAndBody(modBody)...) // Application 6 ModifyRequest
	outerBody := append(idBytes, modApp...)
	return append([]byte{0x30}, encodeBERLengthAndBody(outerBody)...)
}

func encodeBERLengthAndBody(body []byte) []byte {
	l := len(body)
	if l < 128 {
		return append([]byte{byte(l)}, body...)
	}
	var lenBytes []byte
	for tmp := l; tmp > 0; tmp >>= 8 {
		lenBytes = append([]byte{byte(tmp & 0xff)}, lenBytes...)
	}
	header := append([]byte{byte(0x80 | len(lenBytes))}, lenBytes...)
	return append(header, body...)
}
