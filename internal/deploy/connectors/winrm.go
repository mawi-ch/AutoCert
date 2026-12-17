package connectors

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/Azure/go-ntlmssp"
	"github.com/mawi-ch/AutoCert/internal/deploy"
	"github.com/mawi-ch/AutoCert/internal/deploy/winps"
	"github.com/mawi-ch/AutoCert/internal/netguard"
)

// =============================================================================
// WinRM connector: agentless installation on Windows servers (WS-Management over HTTPS, NTLM)
// =============================================================================

// WinRMConnector transfers the certificate as a PFX with a one-time password in chunks into a temp file,
// imports it into LocalMachine\My and optionally binds it to IIS or RDP. The plain-text key
// never lies on the target; the temp file is deleted after the import.
type WinRMConnector struct{}

func (w *WinRMConnector) Type() string { return "winrm" }

type winrmConfig struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	CertSHA256 string `json:"cert_sha256"` // optional: thumbprint of the WinRM certificate (self-signed)
	Role       string `json:"role"`        // store, iis, rdp
	IISSite    string `json:"iis_site"`
	HostHeader string `json:"host_header"`
	IISPort    int    `json:"iis_port"`
	LegacyPFX  bool   `json:"legacy_pfx,omitempty"`
	// RemoveReplaced deletes the previously deployed certificate after rebinding (IIS only, see winps.RemoveReplaced).
	RemoveReplaced bool `json:"remove_replaced,omitempty"`
}

func parseWinRMConfig(raw json.RawMessage) (winrmConfig, error) {
	var cfg winrmConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, errors.New("winrm: invalid configuration")
	}
	cfg.Host = strings.TrimSpace(cfg.Host)
	if cfg.Host == "" || strings.ContainsAny(cfg.Host, "/?#@ ") {
		return cfg, errors.New("winrm requires a valid host (FQDN or IP)")
	}
	if cfg.Port == 0 {
		cfg.Port = 5986
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return cfg, errors.New("winrm: invalid port")
	}
	cfg.CertSHA256 = strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(cfg.CertSHA256))
	if cfg.CertSHA256 != "" {
		if b, err := hex.DecodeString(cfg.CertSHA256); err != nil || len(b) != sha256.Size {
			return cfg, errors.New("winrm: the thumbprint must be a SHA-256 value (64 hex characters)")
		}
	}
	switch cfg.Role {
	case "":
		cfg.Role = "store"
	case "store", "iis", "rdp":
	default:
		return cfg, fmt.Errorf("winrm: unknown role %q (allowed: store, iis, rdp)", cfg.Role)
	}
	return cfg, nil
}

func (w *WinRMConnector) ValidateConfig(raw json.RawMessage) error {
	_, err := parseWinRMConfig(raw)
	return err
}

func (w *WinRMConnector) Deploy(ctx context.Context, bundle deploy.CertBundle, rawCfg json.RawMessage, rawCreds json.RawMessage) (*deploy.DeployResult, error) {
	cfg, err := parseWinRMConfig(rawCfg)
	if err != nil {
		return nil, err
	}
	var creds struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	_ = json.Unmarshal(rawCreds, &creds)
	if strings.TrimSpace(creds.Username) == "" || creds.Password == "" {
		return nil, errors.New("winrm requires user name and password")
	}
	pfx, pw, err := winps.PFXWithOptions(bundle.CertPEM, bundle.ChainPEM, bundle.PrivateKeyPEM, cfg.LegacyPFX)
	if err != nil {
		return nil, err
	}

	c := newWinRMClient(cfg, creds.Username, creds.Password)
	shellID, err := c.createShell(ctx)
	if err != nil {
		return nil, err
	}
	defer c.deleteShell(shellID)

	rnd := make([]byte, 8)
	_, _ = rand.Read(rnd)
	tmp := winps.Quote("autocert-" + hex.EncodeToString(rnd) + ".b64")
	data := base64.StdEncoding.EncodeToString(pfx)
	for _, part := range chunkString(data, winrmChunk) {
		script := fmt.Sprintf(`[IO.File]::AppendAllText((Join-Path $env:TEMP %s), %s)`, tmp, winps.Quote(part))
		if _, err := c.runPowerShell(ctx, shellID, script); err != nil {
			_, _ = c.runPowerShell(context.WithoutCancel(ctx), shellID, fmt.Sprintf(`Remove-Item -LiteralPath (Join-Path $env:TEMP %s) -Force -ErrorAction SilentlyContinue`, tmp))
			return nil, err
		}
	}
	final := fmt.Sprintf(`$tmp = Join-Path $env:TEMP %s
try { $pfxB64 = [IO.File]::ReadAllText($tmp) } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
$pfxPw = %s
`, tmp, winps.Quote(pw)) + winps.ImportScript
	switch cfg.Role {
	case "iis":
		final += winps.IISBinding(cfg.IISSite, cfg.HostHeader, cfg.IISPort)
		if cfg.RemoveReplaced {
			final += winps.RemoveReplaced(bundle.PreviousThumbprintSHA1)
		}
	case "rdp":
		final += winps.RDSRoles([]string{"RDSessionHost"}, "")
	}
	final += `Write-Output ("AUTOCERT_OK:" + $importedCert.Thumbprint)` + "\n"
	out, err := c.runPowerShell(ctx, shellID, final)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(out, "AUTOCERT_OK:") {
		return nil, fmt.Errorf("winrm: unexpected server response (%s)", truncate(out, 300))
	}
	key := "msg.deploy.ok_winrm"
	switch cfg.Role {
	case "iis":
		key = "msg.deploy.ok_winrm_iis"
	case "rdp":
		key = "msg.deploy.ok_winrm_rdp"
	}
	return &deploy.DeployResult{
		ObjectName: cfg.Host + ":" + bundle.ThumbprintSHA1,
		MessageKey: key,
		DeployedAt: time.Now().UTC(),
	}, nil
}

// winrmChunk: Base64 characters per command. A command is passed as UTF-16 Base64 (factor ~2.7);
// this keeps it well below the Windows limit of 32,767 characters per command line.
const winrmChunk = 6000

func chunkString(s string, n int) []string {
	var out []string
	for len(s) > n {
		out = append(out, s[:n])
		s = s[n:]
	}
	if s != "" {
		out = append(out, s)
	}
	return out
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// --- WS-Management (MS-WSMV) Remote Shell: Create, Command, Receive, Delete ---

const (
	wsmanShellURI    = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd"
	wsmanActCreate   = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create"
	wsmanActDelete   = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete"
	wsmanActCommand  = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command"
	wsmanActReceive  = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive"
	wsmanStateDone   = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"
	wsmanTimeoutCode = "2150858793" // Receive without new output within OperationTimeout – poll again
)

type winrmClient struct {
	url        string
	user, pass string
	http       *http.Client
}

func newWinRMClient(cfg winrmConfig, user, pass string) *winrmClient {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.Host}
	if cfg.CertSHA256 != "" {
		// A pinned thumbprint replaces the chain check (typical: self-signed WinRM certificate).
		want := cfg.CertSHA256
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("winrm: server presented no certificate")
			}
			sum := sha256.Sum256(raw[0])
			if hex.EncodeToString(sum[:]) != want {
				return errors.New("winrm: thumbprint of the server certificate does not match")
			}
			return nil
		}
	}
	transport := &http.Transport{
		TLSClientConfig:     tlsCfg,
		DialContext:         netguard.Dialer(15*time.Second, netguard.Options{BlockLoopback: true}).DialContext,
		TLSHandshakeTimeout: 15 * time.Second,
		MaxIdleConnsPerHost: 1, // NTLM authenticates the connection; a reused connection saves handshakes
	}
	return &winrmClient{
		url:  "https://" + net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)) + "/wsman",
		user: user,
		pass: pass,
		// Basic sign-in stays off (negotiator default): NTLM/Negotiate only.
		http: &http.Client{Timeout: 90 * time.Second, Transport: ntlmssp.Negotiator{RoundTripper: transport}, CheckRedirect: netguard.NoRedirects},
	}
}

func newMessageID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func (c *winrmClient) envelope(action, shellID, options, body string) string {
	selector := ""
	if shellID != "" {
		selector = `<w:SelectorSet><w:Selector Name="ShellId">` + xmlEscape(shellID) + `</w:Selector></w:SelectorSet>`
	}
	return `<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">` +
		`<env:Header><a:To>` + xmlEscape(c.url) + `</a:To>` +
		`<a:ReplyTo><a:Address env:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>` +
		`<w:MaxEnvelopeSize env:mustUnderstand="true">153600</w:MaxEnvelopeSize>` +
		`<a:MessageID>` + newMessageID() + `</a:MessageID>` +
		`<w:Locale xml:lang="en-US" env:mustUnderstand="false"/><p:DataLocale xml:lang="en-US" env:mustUnderstand="false"/>` +
		`<w:OperationTimeout>PT30S</w:OperationTimeout>` +
		`<w:ResourceURI env:mustUnderstand="true">` + wsmanShellURI + `</w:ResourceURI>` +
		`<a:Action env:mustUnderstand="true">` + action + `</a:Action>` + selector + options +
		`</env:Header><env:Body>` + body + `</env:Body></env:Envelope>`
}

type wsmanResponse struct {
	ShellID   string `xml:"Body>Shell>ShellId"`
	CommandID string `xml:"Body>CommandResponse>CommandId"`
	Streams   []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"Body>ReceiveResponse>Stream"`
	State struct {
		State    string `xml:"State,attr"`
		ExitCode *int   `xml:"ExitCode"`
	} `xml:"Body>ReceiveResponse>CommandState"`
	Fault struct {
		Reason string `xml:"Reason>Text"`
		Detail struct {
			Code    string `xml:"Code,attr"`
			Message string `xml:"Message"`
		} `xml:"Detail>WSManFault"`
	} `xml:"Body>Fault"`
}

var errWSManTimeout = errors.New("wsman timeout")

func (c *winrmClient) post(ctx context.Context, envelope string) (*wsmanResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, strings.NewReader(envelope))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	req.SetBasicAuth(c.user, c.pass)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("winrm: connection to %s failed: %w", c.url, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, errors.New("winrm: sign-in rejected (check user, password or missing permissions)")
	}
	var out wsmanResponse
	if err := xml.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("winrm: HTTP %d without a valid response", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		if out.Fault.Detail.Code == wsmanTimeoutCode {
			return nil, errWSManTimeout
		}
		msg := strings.TrimSpace(out.Fault.Detail.Message)
		if msg == "" {
			msg = strings.TrimSpace(out.Fault.Reason)
		}
		return nil, fmt.Errorf("winrm: HTTP %d: %s", resp.StatusCode, truncate(msg, 300))
	}
	return &out, nil
}

func (c *winrmClient) createShell(ctx context.Context) (string, error) {
	opts := `<w:OptionSet><w:Option Name="WINRS_NOPROFILE">TRUE</w:Option><w:Option Name="WINRS_CODEPAGE">65001</w:Option></w:OptionSet>`
	body := `<rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>`
	r, err := c.post(ctx, c.envelope(wsmanActCreate, "", opts, body))
	if err != nil {
		return "", err
	}
	if r.ShellID == "" {
		return "", errors.New("winrm: server did not create a shell")
	}
	return r.ShellID, nil
}

func (c *winrmClient) deleteShell(shellID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, _ = c.post(ctx, c.envelope(wsmanActDelete, shellID, "", ""))
}

// runPowerShell starts powershell.exe with the script as -EncodedCommand and collects stdout
// until the command has finished. An exit code ≠ 0 is reported with the (cleaned) error output.
func (c *winrmClient) runPowerShell(ctx context.Context, shellID, script string) (string, error) {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, v := range u {
		b[2*i], b[2*i+1] = byte(v), byte(v>>8)
	}
	args := "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + base64.StdEncoding.EncodeToString(b)
	opts := `<w:OptionSet><w:Option Name="WINRS_CONSOLEMODE_STDIN">TRUE</w:Option><w:Option Name="WINRS_SKIP_CMD_SHELL">TRUE</w:Option></w:OptionSet>`
	body := `<rsp:CommandLine><rsp:Command>powershell.exe</rsp:Command><rsp:Arguments>` + args + `</rsp:Arguments></rsp:CommandLine>`
	r, err := c.post(ctx, c.envelope(wsmanActCommand, shellID, opts, body))
	if err != nil {
		return "", err
	}
	if r.CommandID == "" {
		return "", errors.New("winrm: server did not accept the command")
	}
	var stdout, stderr strings.Builder
	recv := `<rsp:Receive><rsp:DesiredStream CommandId="` + xmlEscape(r.CommandID) + `">stdout stderr</rsp:DesiredStream></rsp:Receive>`
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		rr, err := c.post(ctx, c.envelope(wsmanActReceive, shellID, "", recv))
		if errors.Is(err, errWSManTimeout) {
			continue
		}
		if err != nil {
			return "", err
		}
		for _, s := range rr.Streams {
			dec, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(s.Value))
			if s.Name == "stderr" {
				stderr.Write(dec)
			} else {
				stdout.Write(dec)
			}
		}
		if rr.State.State == wsmanStateDone {
			if rr.State.ExitCode != nil && *rr.State.ExitCode != 0 {
				return "", fmt.Errorf("winrm: PowerShell error (exit code %d): %s", *rr.State.ExitCode, truncate(cleanCLIXML(stderr.String()), 500))
			}
			return stdout.String(), nil
		}
	}
}

var clixmlErr = regexp.MustCompile(`<S S="Error">(.*?)</S>`)

// cleanCLIXML makes the serialized error output of powershell.exe readable.
func cleanCLIXML(s string) string {
	if !strings.HasPrefix(strings.TrimSpace(s), "#< CLIXML") {
		return s
	}
	var parts []string
	for _, m := range clixmlErr.FindAllStringSubmatch(s, -1) {
		parts = append(parts, strings.ReplaceAll(m[1], "_x000D__x000A_", " "))
	}
	return strings.TrimSpace(strings.Join(parts, ""))
}
