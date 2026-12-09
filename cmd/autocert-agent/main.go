package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/mawi-ch/AutoCert/internal/agent"
	"github.com/mawi-ch/AutoCert/internal/deploy"
	"github.com/mawi-ch/AutoCert/internal/deploy/connectors"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/modules"
	"github.com/mawi-ch/AutoCert/internal/netguard"
	"github.com/mawi-ch/AutoCert/internal/revocation"
	"github.com/mawi-ch/AutoCert/internal/store"
	"github.com/mawi-ch/AutoCert/internal/updater"
	"github.com/mawi-ch/AutoCert/internal/version"
	"github.com/mawi-ch/AutoCert/internal/winsvc"
)

const AgentVersion = version.Version

const windowsServiceName = "AutoCertAgent"

func main() {
	var (
		selfTest      = flag.Bool("self-test", false, "Runs the cryptographic self-test for the auto-update")
		serverURL     = flag.String("server", os.Getenv("AUTOCERT_SERVER_URL"), "AutoCert Agent-URL (Port 8446, z. B. https://autocert.intern.lan:8446)")
		agentID       = flag.String("agent-id", os.Getenv("AUTOCERT_AGENT_ID"), "Eindeutige Agent-UUID")
		clientCert    = flag.String("cert", os.Getenv("AUTOCERT_AGENT_CERT"), "mTLS client certificate (PEM)")
		clientKey     = flag.String("key", os.Getenv("AUTOCERT_AGENT_KEY"), "mTLS Client-Private-Key (PEM)")
		caCert        = flag.String("ca", os.Getenv("AUTOCERT_CA_CERT"), "Root/sub-CA certificate for verifying the server (PEM)")
		releasePubHex = flag.String("release-pubkey", os.Getenv("AUTOCERT_RELEASE_PUBKEY_HEX"), "Ed25519 public key for signed agent auto-updates")
		pollInterval  = flag.Duration("interval", 20*time.Second, "Polling interval for new jobs (outbound only)")
		serviceCmd    = flag.String("service", "", "Manage the Windows service: install (with all other parameters), uninstall, status")
	)
	flag.Parse()

	if *serviceCmd != "" {
		if err := handleServiceCommand(*serviceCmd); err != nil {
			log.Fatalf("service command failed: %v", err)
		}
		return
	}

	if *selfTest {
		fmt.Printf("autocert-agent %s (%s/%s) self-test OK\n", AgentVersion, runtime.GOOS, runtime.GOARCH)
		os.Exit(0)
	}

	if *serverURL == "" || *agentID == "" {
		log.Fatal("autocert-agent requires --server (or AUTOCERT_SERVER_URL) and --agent-id (or AUTOCERT_AGENT_ID)")
	}

	httpClient, err := buildMTLSClient(*clientCert, *clientKey, *caCert)
	if err != nil {
		log.Fatalf("mTLS configuration failed: %v", err)
	}

	localInstaller := agent.NewLocalInstaller("")
	relayConnectors := connectors.RelayMap()

	run := func(ctx context.Context) {
		runAgent(ctx, httpClient, strings.TrimRight(*serverURL, "/"), *agentID, *releasePubHex, *pollInterval, localInstaller, relayConnectors)
	}
	if winsvc.IsService() {
		// A service has no console: write the log next to the certificates.
		// shortcut: the file grows without rotation; switch to rotation if needed.
		if *clientCert != "" {
			if f, err := os.OpenFile(filepath.Join(filepath.Dir(*clientCert), "agent.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
				log.SetOutput(f)
			}
		}
		if err := winsvc.Run(windowsServiceName, run); err != nil {
			log.Fatalf("Windows service error: %v", err)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	run(ctx)
}

func runAgent(ctx context.Context, httpClient *http.Client, serverURL, agentID, releasePubHex string, pollInterval time.Duration,
	localInstaller *agent.LocalInstaller, relayConnectors map[string]deploy.TargetConnector) {
	log.Printf("AutoCert Agent %s (%s/%s) started – connecting outbound only to %s", AgentVersion, runtime.GOOS, runtime.GOARCH, serverURL)

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		pollAndExecuteJobs(ctx, httpClient, serverURL, agentID, releasePubHex, localInstaller, relayConnectors)
		select {
		case <-ctx.Done():
			log.Println("AutoCert Agent shutting down cleanly.")
			return
		case <-ticker.C:
		}
	}
}

func pollAndExecuteJobs(
	ctx context.Context,
	client *http.Client,
	baseURL, agentID, releasePubHex string,
	localInstaller *agent.LocalInstaller,
	relayConnectors map[string]deploy.TargetConnector,
) {
	pollURL := fmt.Sprintf("%s/agent/v1/%s/jobs", baseURL, agentID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pollURL, bytes.NewReader([]byte(fmt.Sprintf(`{"version":%q,"os_arch":"%s/%s"}`, AgentVersion, runtime.GOOS, runtime.GOARCH))))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		log.Printf("poll warning: %v", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("poll warning: server responded %s", resp.Status)
		return
	}

	var jobs []store.AgentJob
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8*1024*1024)).Decode(&jobs); err != nil {
		log.Printf("poll warning: response not readable: %v", err)
		return
	}

	for _, job := range jobs {
		ok := true
		msg := "done"
		switch job.JobType {
		case "deploy_cert":
			var p struct {
				ConnectorType string            `json:"connector_type"`
				ExecutionMode string            `json:"execution_mode"`
				Config        json.RawMessage   `json:"config"`
				Credentials   json.RawMessage   `json:"credentials"`
				Bundle        deploy.CertBundle `json:"bundle"`
				// The approved module.json for connector types module:<id>; the job payload is sealed on the server.
				ModuleManifest []byte `json:"module_manifest,omitempty"`
			}
			if uErr := json.Unmarshal(job.PayloadJSON, &p); uErr != nil {
				ok = false
				msg = uErr.Error()
			} else if p.ExecutionMode == "site_relay" || len(p.ModuleManifest) > 0 {
				// Site relay in another network: runs built-in connectors and modules locally in that network.
				conn, cErr := relayConnector(relayConnectors, p.ConnectorType, p.ModuleManifest)
				if cErr == nil {
					var res *deploy.DeployResult
					if res, cErr = conn.Deploy(ctx, p.Bundle, p.Config, p.Credentials); cErr == nil {
						msg = res.Text(i18n.Default)
					}
				}
				if cErr != nil {
					ok = false
					msg = cErr.Error()
				}
			} else {
				// Local tier-0/tier-1 installation (Windows DC, Exchange, NPS, RDS, IIS, Linux)
				res, iErr := localInstaller.Install(ctx, p.ConnectorType, p.Bundle, p.Config)
				if iErr != nil {
					ok = false
					msg = iErr.Error()
				} else {
					msg = res.Text(i18n.Default)
				}
			}

		case "publish_crl":
			// Local CRL push into the Active Directory (LDAP CDP) or an SMB share of the other network via site relay.
			var p struct {
				PublisherType string          `json:"publisher_type"`
				Config        json.RawMessage `json:"config"`
				CASlug        string          `json:"ca_slug"`
				CRLDERB64     string          `json:"crl_der_b64"`
				CRLPEM        string          `json:"crl_pem"`
				CRLJSON       string          `json:"crl_json"`
			}
			if uErr := json.Unmarshal(job.PayloadJSON, &p); uErr != nil {
				ok = false
				msg = uErr.Error()
			} else {
				derBytes, _ := base64.StdEncoding.DecodeString(p.CRLDERB64)
				disp := revocation.NewPublisherDispatcher(nil, nil)
				pubErr := disp.ExecuteDirect(ctx, &store.CRLPublisher{
					PublisherType: p.PublisherType,
					ConfigJSON:    p.Config,
				}, &revocation.CRLBundle{
					CASlug: p.CASlug,
					DER:    derBytes,
					PEM:    []byte(p.CRLPEM),
					JSON:   []byte(p.CRLJSON),
				})
				if pubErr != nil {
					ok = false
					msg = pubErr.Error()
				} else {
					msg = "CRL published locally in the tenant network (" + p.PublisherType + ")"
				}
			}

		case "dns_txt":
			// DNS-01 on a Windows DNS server in the agent's network (provider agent_windows_dns).
			var q agent.DNSTXTRequest
			if uErr := json.Unmarshal(job.PayloadJSON, &q); uErr != nil {
				ok, msg = false, uErr.Error()
			} else if out, rErr := q.Run(ctx); rErr != nil {
				ok, msg = false, rErr.Error()
			} else {
				msg = out
			}

		case "agent_update":
			if os.Getenv("AUTOCERT_AGENT_CONTAINER") == "1" {
				// In a container the binary is part of the image or mounted read-only.
				ok = false
				msg = "agent runs in a container: update with a new image or binary and restart the container"
			} else if releasePubHex == "" {
				ok = false
				msg = "no Ed25519 release public key configured"
			} else {
				var m updater.ReleaseManifest
				pubBytes, hErr := hex.DecodeString(strings.TrimSpace(releasePubHex))
				if uErr := json.Unmarshal(job.PayloadJSON, &m); uErr != nil {
					ok = false
					msg = fmt.Sprintf("invalid update manifest: %v", uErr)
				} else if hErr != nil || len(pubBytes) != ed25519.PublicKeySize {
					ok = false
					msg = "invalid Ed25519 release public key"
				} else if newBin, dErr := downloadAgentUpdateBinary(ctx, client, baseURL, m.DownloadURL); dErr != nil {
					ok = false
					msg = dErr.Error()
				} else if execPath, eErr := os.Executable(); eErr != nil {
					ok = false
					msg = fmt.Sprintf("cannot determine executable path: %v", eErr)
				} else if uErr := updater.ApplySignedAgentUpdateChecked(ed25519.PublicKey(pubBytes), AgentVersion, runtime.GOOS+"/"+runtime.GOARCH, m, newBin, execPath); uErr != nil {
					ok = false
					msg = uErr.Error()
				} else {
					msg = "signed agent update installed: " + m.Version
				}
			}
		}

		log.Printf("job %s (%s): success=%t – %s", job.ID, job.JobType, ok, msg)
		ackBody, _ := json.Marshal(map[string]any{"success": ok, "message": msg})
		ackURL := fmt.Sprintf("%s/agent/v1/%s/jobs/%s/ack", baseURL, agentID, job.ID)
		ackReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ackURL, bytes.NewReader(ackBody))
		ackReq.Header.Set("Content-Type", "application/json")
		if r, aErr := client.Do(ackReq); aErr == nil {
			r.Body.Close()
		}
	}
}

// handleServiceCommand sets up the Windows service. On install all other parameters
// (with absolute file paths) are passed to the service so it starts right away without a console.
func handleServiceCommand(action string) error {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "install":
		args := serviceArgs()
		if !hasFlag(args, "server") || !hasFlag(args, "agent-id") {
			return fmt.Errorf("install requires --server and --agent-id (plus --cert, --key, --ca)")
		}
		return winsvc.Install(windowsServiceName, "AutoCert Agent",
			"AutoCert Agent – installs certificates locally, connects outbound only (mTLS, port 8446)", true, args...)
	case "uninstall", "remove":
		return winsvc.Uninstall(windowsServiceName)
	case "status":
		return winsvc.Status(windowsServiceName)
	}
	return fmt.Errorf("unknown --service command %q (allowed: install, uninstall, status)", action)
}

func downloadAgentUpdateBinary(ctx context.Context, agentClient *http.Client, baseURL, rawURL string) ([]byte, error) {
	dlURL, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || dlURL.Scheme != "https" || dlURL.Host == "" {
		return nil, fmt.Errorf("invalid agent update download URL %q (https required)", rawURL)
	}
	srvURL, _ := url.Parse(baseURL)
	var dlClient *http.Client
	if srvURL != nil && dlURL.Scheme == srvURL.Scheme && strings.EqualFold(dlURL.Host, srvURL.Host) {
		dlClient = &http.Client{
			Transport:     agentClient.Transport,
			Timeout:       60 * time.Second,
			CheckRedirect: netguard.NoRedirects,
		}
	} else {
		// Never present the agent's mTLS client certificate to third-party hosts (e.g. GitHub/CDN).
		dlClient = &http.Client{
			Timeout: 60 * time.Second,
			Transport: &http.Transport{
				DialContext:     netguard.Dialer(10*time.Second, netguard.Options{BlockLoopback: true}).DialContext,
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return fmt.Errorf("too many redirects downloading agent update")
				}
				if req.URL.Scheme != "https" {
					return fmt.Errorf("redirect to non-https URL rejected")
				}
				return nil
			},
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := dlClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("agent update download failed: HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64*1024*1024))
}

// serviceArgs takes over all set flags except --service; file paths become absolute.
func serviceArgs() []string {
	var args []string
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "service" {
			return
		}
		v := f.Value.String()
		if f.Name == "cert" || f.Name == "key" || f.Name == "ca" {
			if abs, err := filepath.Abs(v); err == nil {
				v = abs
			}
		}
		args = append(args, "--"+f.Name+"="+v)
	})
	return args
}

func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "--"+name+"=") {
			return true
		}
	}
	return false
}

func buildMTLSClient(certFile, keyFile, caFile string) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if certFile != "" && keyFile != "" {
		pair, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		tlsCfg.Certificates = []tls.Certificate{pair}
	}
	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pemBytes)
		tlsCfg.RootCAs = pool
	}
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}, nil
}

// relayConnector returns the connector for a site-relay job: a module sent along with the job or a built-in one.
func relayConnector(builtin map[string]deploy.TargetConnector, connectorType string, manifest []byte) (deploy.TargetConnector, error) {
	if len(manifest) > 0 {
		m, err := modules.Parse(manifest)
		if err != nil {
			return nil, err
		}
		if m.Kind != modules.KindTarget || modules.Code(m.ID) != connectorType {
			return nil, fmt.Errorf("module %s does not match connector type %s", m.ID, connectorType)
		}
		return &connectors.ModuleConnector{M: m}, nil
	}
	if conn, ok := builtin[connectorType]; ok {
		return conn, nil
	}
	return nil, fmt.Errorf("unknown site-relay connector: %s (agent %s too old?)", connectorType, AgentVersion)
}
