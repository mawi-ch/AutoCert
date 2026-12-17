package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mawi-ch/AutoCert/internal/agent"
	"github.com/mawi-ch/AutoCert/internal/deploy"
	"github.com/mawi-ch/AutoCert/internal/deploy/connectors"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/modules"
	"github.com/mawi-ch/AutoCert/internal/monitor"
	"github.com/mawi-ch/AutoCert/internal/netguard"
	"github.com/mawi-ch/AutoCert/internal/revocation"
	"github.com/mawi-ch/AutoCert/internal/store"
	"github.com/mawi-ch/AutoCert/internal/updater"
	"github.com/mawi-ch/AutoCert/internal/version"
	"github.com/mawi-ch/AutoCert/internal/winsvc"
)

const (
	AgentVersion       = version.Version
	windowsServiceName = "AutoCertAgent"
	maxAgentLogBytes   = 10 << 20 // 10 MiB log rotation cap
	mtlsRenewBefore    = 30 * 24 * time.Hour
	jobTimeout         = 5 * time.Minute
)

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func main() {
	var (
		selfTest          = flag.Bool("self-test", false, "Runs the cryptographic self-test for the auto-update")
		checkOnly         = flag.Bool("check", false, "Validates mTLS certificate and connectivity to AutoCert Server, then exits")
		serverURL         = flag.String("server", os.Getenv("AUTOCERT_SERVER_URL"), "AutoCert Agent-URL (Port 8446, e.g. https://autocert.intern.lan:8446)")
		agentID           = flag.String("agent-id", os.Getenv("AUTOCERT_AGENT_ID"), "Unique Agent UUID")
		clientCert        = flag.String("cert", os.Getenv("AUTOCERT_AGENT_CERT"), "mTLS client certificate (PEM)")
		clientKey         = flag.String("key", os.Getenv("AUTOCERT_AGENT_KEY"), "mTLS client private key (PEM)")
		caCert            = flag.String("ca", os.Getenv("AUTOCERT_CA_CERT"), "Root/sub-CA certificate for verifying the server (PEM)")
		releasePubHex     = flag.String("release-pubkey", os.Getenv("AUTOCERT_RELEASE_PUBKEY_HEX"), "Ed25519 public key for signed agent auto-updates")
		agentMode         = flag.String("mode", envOr("AUTOCERT_AGENT_MODE", "all"), "Execution mode: all, local, or relay")
		allowedRelayCIDRs = flag.String("allowed-relay-cidrs", os.Getenv("AUTOCERT_ALLOWED_RELAY_CIDRS"), "Optional comma-separated CIDRs permitted for relay/probe targets")
		pollInterval      = flag.Duration("interval", 20*time.Second, "Polling interval for new jobs (outbound only)")
		serviceCmd        = flag.String("service", "", "Manage the Windows service: install (with all other parameters), uninstall, status")
	)
	flag.Parse()

	if *serviceCmd != "" {
		if err := handleServiceCommand(*serviceCmd); err != nil {
			log.Fatalf("service command failed: %v", err)
		}
		return
	}

	if *selfTest {
		if err := runSelfTest(*clientCert, *clientKey); err != nil {
			log.Fatalf("self-test failed: %v", err)
		}
		fmt.Printf("autocert-agent %s (%s/%s) self-test OK\n", AgentVersion, runtime.GOOS, runtime.GOARCH)
		os.Exit(0)
	}

	mode := strings.ToLower(strings.TrimSpace(*agentMode))
	switch mode {
	case "all", "local", "relay":
	default:
		log.Fatalf("invalid --mode %q (expected all, local, or relay)", *agentMode)
	}

	relayNets, err := parseCIDRList(*allowedRelayCIDRs)
	if err != nil {
		log.Fatalf("invalid --allowed-relay-cidrs: %v", err)
	}

	if *serverURL == "" || *agentID == "" {
		log.Fatal("autocert-agent requires --server (or AUTOCERT_SERVER_URL) and --agent-id (or AUTOCERT_AGENT_ID)")
	}

	mtlsState, httpClient, err := buildMTLSClient(*clientCert, *clientKey, *caCert)
	if err != nil {
		log.Fatalf("mTLS configuration failed: %v", err)
	}

	baseURL := strings.TrimRight(*serverURL, "/")
	if *checkOnly {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := checkServerConnectivity(ctx, httpClient, baseURL, *agentID); err != nil {
			log.Fatalf("connectivity check failed: %v", err)
		}
		fmt.Printf("autocert-agent check OK: connected to %s as agent %s (cert valid until %s)\n",
			baseURL, *agentID, mtlsState.notAfter().Format(time.RFC3339))
		return
	}

	localInstaller := agent.NewLocalInstaller("")
	relayConnectors := connectors.RelayMap()
	cfg := agentRunConfig{
		serverURL:         baseURL,
		agentID:           *agentID,
		caFile:            *caCert,
		releasePubHex:     *releasePubHex,
		mode:              mode,
		allowedRelayCIDRs: relayNets,
		pollInterval:      *pollInterval,
		mtls:              mtlsState,
	}

	run := func(ctx context.Context) {
		runAgent(ctx, httpClient, cfg, localInstaller, relayConnectors)
	}
	if winsvc.IsService() {
		if *clientCert != "" {
			if lw, lErr := newRotatingLogWriter(filepath.Join(filepath.Dir(*clientCert), "agent.log"), maxAgentLogBytes); lErr == nil {
				log.SetOutput(lw)
				defer lw.Close()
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

func runSelfTest(certFile, keyFile string) error {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Errorf("CSPRNG unavailable: %w", err)
	}
	ctrl := netguard.Control(netguard.Options{BlockLoopback: true})
	if err := ctrl("tcp", "169.254.169.254:80", nil); err == nil {
		return errors.New("netguard check failed to block metadata IP")
	}
	if certFile != "" && keyFile != "" {
		if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
			return fmt.Errorf("mTLS keypair unreadable: %w", err)
		}
	}
	return nil
}

func checkServerConnectivity(ctx context.Context, client *http.Client, baseURL, agentID string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/agent/v1/%s/ping", baseURL, url.PathEscape(agentID)), nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("agent mTLS ping returned HTTP %s", resp.Status)
	}
	return nil
}

type agentRunConfig struct {
	serverURL         string
	agentID           string
	caFile            string
	releasePubHex     string
	mode              string
	allowedRelayCIDRs []*net.IPNet
	pollInterval      time.Duration
	mtls              *agentMTLSState
}

func runAgent(ctx context.Context, httpClient *http.Client, cfg agentRunConfig,
	localInstaller *agent.LocalInstaller, relayConnectors map[string]deploy.TargetConnector) {
	log.Printf("AutoCert Agent %s (%s/%s, mode=%s) started – connecting outbound only to %s",
		AgentVersion, runtime.GOOS, runtime.GOARCH, cfg.mode, cfg.serverURL)

	consecutiveErrs := 0
	var lastRenewAttempt time.Time
	var lastTrustRefresh time.Time

	for {
		if cfg.mtls != nil && cfg.mtls.needsRenewal(mtlsRenewBefore) && time.Since(lastRenewAttempt) > 6*time.Hour {
			lastRenewAttempt = time.Now()
			if err := renewMTLSClientCert(ctx, httpClient, cfg); err != nil {
				log.Printf("mTLS certificate renewal warning: %v", err)
			} else {
				log.Printf("mTLS client certificate renewed seamlessly (next expiry %s)", cfg.mtls.notAfter().Format(time.RFC3339))
			}
		}

		if cfg.mtls != nil && cfg.caFile != "" && time.Since(lastTrustRefresh) > 24*time.Hour {
			lastTrustRefresh = time.Now()
			if err := refreshTrustBundle(ctx, httpClient, cfg); err != nil {
				log.Printf("trust bundle refresh warning: %v", err)
			}
		}

		okPoll, updated := pollAndExecuteJobs(ctx, httpClient, cfg, localInstaller, relayConnectors)
		if updated {
			log.Println("Agent updated successfully; exiting cleanly for service restart into new binary.")
			os.Exit(0)
		}
		if okPoll {
			consecutiveErrs = 0
		} else {
			consecutiveErrs++
		}

		wait := nextPollDelay(cfg.pollInterval, consecutiveErrs)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			log.Println("AutoCert Agent shutting down cleanly.")
			return
		case <-timer.C:
		}
	}
}

func nextPollDelay(base time.Duration, consecutiveErrs int) time.Duration {
	if base <= 0 {
		base = 20 * time.Second
	}
	delay := base
	if consecutiveErrs > 0 {
		shift := min(consecutiveErrs, 5)
		delay = base * time.Duration(1<<shift)
		if delay > 5*time.Minute {
			delay = 5 * time.Minute
		}
	}
	// +/- 20% jitter avoids thundering herd when many agents reconnect after a server restart.
	jitterSpan := float64(delay) * 0.2
	delta := (mrand.Float64()*2 - 1) * jitterSpan
	out := time.Duration(float64(delay) + delta)
	if out < time.Second {
		out = time.Second
	}
	return out
}

func renewMTLSClientCert(ctx context.Context, client *http.Client, cfg agentRunConfig) error {
	if os.Getenv("AUTOCERT_AGENT_CONTAINER") == "1" {
		return errors.New("container mode mounts read-only certs; rotate compose configs on host")
	}
	if cfg.mtls == nil || cfg.mtls.certFile == "" || cfg.mtls.keyFile == "" {
		return errors.New("no writable cert/key path configured")
	}
	host, _ := os.Hostname()
	if strings.TrimSpace(host) == "" {
		host = cfg.agentID
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: host},
		DNSNames: []string{host},
	}, priv)
	if err != nil {
		return err
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	localKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	reqBody, _ := json.Marshal(map[string]string{"csr_pem": string(csrPEM)})
	rCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rCtx, http.MethodPost, fmt.Sprintf("%s/agent/v1/%s/renew", cfg.serverURL, cfg.agentID), bytes.NewReader(reqBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server responded %s", resp.Status)
	}
	var out struct {
		CertPEM    string `json:"cert_pem"`
		KeyPEM     string `json:"key_pem"`
		CAChainPEM string `json:"ca_chain_pem"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1*1024*1024)).Decode(&out); err != nil {
		return err
	}
	keyPEMToUse := localKeyPEM
	if strings.TrimSpace(out.KeyPEM) != "" {
		keyPEMToUse = []byte(out.KeyPEM)
	}
	if strings.TrimSpace(out.CertPEM) == "" || len(keyPEMToUse) == 0 {
		return errors.New("server response missing renewed certificate or key")
	}
	pair, err := tls.X509KeyPair([]byte(out.CertPEM), keyPEMToUse)
	if err != nil {
		return fmt.Errorf("renewed keypair invalid: %w", err)
	}
	if err := writeAtomicFile(cfg.mtls.certFile, []byte(out.CertPEM), 0o644); err != nil {
		return err
	}
	if err := writeAtomicFile(cfg.mtls.keyFile, keyPEMToUse, 0o600); err != nil {
		return err
	}
	if cfg.caFile != "" && strings.TrimSpace(out.CAChainPEM) != "" {
		if err := writeAtomicFile(cfg.caFile, []byte(out.CAChainPEM), 0o644); err == nil {
			cfg.mtls.reloadCA([]byte(out.CAChainPEM))
		}
	}
	cfg.mtls.swap(&pair)
	return nil
}

func writeAtomicFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".autocert-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func pollAndExecuteJobs(
	ctx context.Context,
	client *http.Client,
	cfg agentRunConfig,
	localInstaller *agent.LocalInstaller,
	relayConnectors map[string]deploy.TargetConnector,
) (pollOK bool, updated bool) {
	pollURL := fmt.Sprintf("%s/agent/v1/%s/jobs", cfg.serverURL, cfg.agentID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pollURL, bytes.NewReader([]byte(fmt.Sprintf(`{"version":%q,"os_arch":"%s/%s"}`, AgentVersion, runtime.GOOS, runtime.GOARCH))))
	if err != nil {
		return false, false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		log.Printf("poll warning: %v", err)
		return false, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("poll warning: server responded %s", resp.Status)
		return false, false
	}

	var jobs []store.AgentJob
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8*1024*1024)).Decode(&jobs); err != nil {
		log.Printf("poll warning: response not readable: %v", err)
		return false, false
	}

	for _, job := range jobs {
		jobCtx, jobCancel := context.WithTimeout(ctx, jobTimeout)
		ok := true
		msg := "done"
		var text *store.I18nText // deploy outcome as message key, so the server shows it in each user's language
		jobUpdated := false

		switch job.JobType {
		case "deploy_cert":
			var p struct {
				ConnectorType  string            `json:"connector_type"`
				ExecutionMode  string            `json:"execution_mode"`
				Config         json.RawMessage   `json:"config"`
				Credentials    json.RawMessage   `json:"credentials"`
				Bundle         deploy.CertBundle `json:"bundle"`
				ModuleManifest []byte            `json:"module_manifest,omitempty"`
			}
			if uErr := json.Unmarshal(job.PayloadJSON, &p); uErr != nil {
				ok, msg = false, uErr.Error()
			} else if p.ExecutionMode == "site_relay" || len(p.ModuleManifest) > 0 {
				if cfg.mode == "local" {
					ok, msg = false, "agent running in local-only mode: site_relay job rejected"
				} else if err := checkRelayCIDRPolicy(jobCtx, cfg.allowedRelayCIDRs, extractTargetHost(p.Config)); err != nil {
					ok, msg = false, err.Error()
				} else {
					conn, cErr := relayConnector(relayConnectors, p.ConnectorType, p.ModuleManifest)
					if cErr == nil {
						var res *deploy.DeployResult
						if res, cErr = conn.Deploy(jobCtx, p.Bundle, p.Config, p.Credentials); cErr == nil {
							msg = res.Text(i18n.Default)
							t := res.I18nText()
							text = &t
						}
					}
					if cErr != nil {
						t := store.StatusText(cErr)
						ok, msg, text = false, cErr.Error(), &t
					}
				}
			} else {
				if cfg.mode == "relay" {
					ok, msg = false, "agent running in relay-only mode: local installer job rejected"
				} else {
					res, iErr := localInstaller.Install(jobCtx, p.ConnectorType, p.Bundle, p.Config, p.Credentials)
					if iErr != nil {
						t := store.StatusText(iErr)
						ok, msg, text = false, iErr.Error(), &t
					} else {
						msg = res.Text(i18n.Default)
						t := res.I18nText()
						text = &t
					}
				}
			}

		case "publish_crl":
			if cfg.mode == "local" {
				ok, msg = false, "agent running in local-only mode: publish_crl job rejected"
			} else {
				var p struct {
					PublisherType string          `json:"publisher_type"`
					Config        json.RawMessage `json:"config"`
					CASlug        string          `json:"ca_slug"`
					CRLDERB64     string          `json:"crl_der_b64"`
					CRLPEM        string          `json:"crl_pem"`
					CRLJSON       string          `json:"crl_json"`
					CRLCSV        string          `json:"crl_csv"`
				}
				if uErr := json.Unmarshal(job.PayloadJSON, &p); uErr != nil {
					ok, msg = false, uErr.Error()
				} else if err := checkRelayCIDRPolicy(jobCtx, cfg.allowedRelayCIDRs, extractTargetHost(p.Config)); err != nil {
					ok, msg = false, err.Error()
				} else {
					derBytes, _ := base64.StdEncoding.DecodeString(p.CRLDERB64)
					disp := revocation.NewPublisherDispatcher(nil, nil)
					pubErr := disp.ExecuteRelayJob(jobCtx, &store.CRLPublisher{
						PublisherType: p.PublisherType,
						ConfigJSON:    p.Config,
					}, &revocation.CRLBundle{
						CASlug: p.CASlug,
						DER:    derBytes,
						PEM:    []byte(p.CRLPEM),
						JSON:   []byte(p.CRLJSON),
						CSV:    []byte(p.CRLCSV),
					})
					if pubErr != nil {
						ok, msg = false, pubErr.Error()
					} else {
						msg = "CRL published locally in the tenant network (" + p.PublisherType + ")"
					}
				}
			}

		case "dns_txt":
			var q agent.DNSTXTRequest
			if uErr := json.Unmarshal(job.PayloadJSON, &q); uErr != nil {
				ok, msg = false, uErr.Error()
			} else if out, rErr := q.Run(jobCtx); rErr != nil {
				ok, msg = false, rErr.Error()
			} else {
				msg = out
			}

		case "iis_sites":
			if cfg.mode == "relay" {
				ok, msg = false, "agent running in relay-only mode: iis_sites job rejected"
			} else if sites, sErr := agent.ListIISSites(jobCtx); sErr != nil {
				ok, msg = false, sErr.Error()
			} else {
				encoded, _ := json.Marshal(sites)
				msg = string(encoded)
			}

		case "tls_probe":
			if cfg.mode == "local" {
				ok, msg = false, "agent running in local-only mode: tls_probe job rejected"
			} else {
				var p struct {
					Host               string `json:"host"`
					Port               int    `json:"port"`
					Protocol           string `json:"protocol"`
					SNI                string `json:"sni"`
					ExpectedThumbprint string `json:"expected_thumbprint"`
				}
				if uErr := json.Unmarshal(job.PayloadJSON, &p); uErr != nil {
					ok, msg = false, uErr.Error()
				} else if err := checkRelayCIDRPolicy(jobCtx, cfg.allowedRelayCIDRs, p.Host); err != nil {
					ok, msg = false, err.Error()
				} else {
					res, pErr := monitor.ProbeEndpoint(jobCtx, p.Host, p.Port, p.Protocol, p.SNI, p.ExpectedThumbprint)
					if pErr != nil || res == nil {
						ok = false
						if pErr != nil {
							msg = pErr.Error()
						} else {
							msg = "probe returned no result"
						}
					} else {
						encoded, _ := json.Marshal(res)
						msg = string(encoded)
					}
				}
			}

		case "agent_update":
			if os.Getenv("AUTOCERT_AGENT_CONTAINER") == "1" {
				ok = false
				msg = "agent runs in a container: update with a new image or binary and restart the container"
			} else if cfg.releasePubHex == "" {
				ok = false
				msg = "no Ed25519 release public key configured"
			} else {
				var m updater.ReleaseManifest
				pubBytes, hErr := hex.DecodeString(strings.TrimSpace(cfg.releasePubHex))
				if uErr := json.Unmarshal(job.PayloadJSON, &m); uErr != nil {
					ok, msg = false, fmt.Sprintf("invalid update manifest: %v", uErr)
				} else if hErr != nil || len(pubBytes) != ed25519.PublicKeySize {
					ok, msg = false, "invalid Ed25519 release public key"
				} else if newBin, dErr := downloadAgentUpdateBinary(jobCtx, client, cfg.serverURL, m.DownloadURL); dErr != nil {
					ok, msg = false, dErr.Error()
				} else if execPath, eErr := os.Executable(); eErr != nil {
					ok, msg = false, fmt.Sprintf("cannot determine executable path: %v", eErr)
				} else if uErr := updater.ApplySignedAgentUpdateChecked(ed25519.PublicKey(pubBytes), AgentVersion, runtime.GOOS+"/"+runtime.GOARCH, m, newBin, execPath); uErr != nil {
					ok, msg = false, uErr.Error()
				} else {
					msg = "signed agent update installed: " + m.Version
					jobUpdated = true
				}
			}

		default:
			ok, msg = false, fmt.Sprintf("unknown job type: %s", job.JobType)
		}

		jobCancel()
		log.Printf("job %s (%s): success=%t – %s", job.ID, job.JobType, ok, msg)
		ackJobWithRetry(ctx, client, cfg.serverURL, cfg.agentID, job.ID, ok, msg, text)
		if jobUpdated {
			return true, true
		}
	}
	return true, false
}

func ackJobWithRetry(ctx context.Context, client *http.Client, baseURL, agentID, jobID string, ok bool, msg string, text *store.I18nText) {
	ackBody, _ := json.Marshal(map[string]any{"success": ok, "message": msg, "text": text})
	ackURL := fmt.Sprintf("%s/agent/v1/%s/jobs/%s/ack", baseURL, agentID, jobID)
	baseCtx := context.WithoutCancel(ctx)
	for attempt := range 3 {
		aCtx, cancel := context.WithTimeout(baseCtx, 15*time.Second)
		ackReq, rErr := http.NewRequestWithContext(aCtx, http.MethodPost, ackURL, bytes.NewReader(ackBody))
		if rErr != nil {
			cancel()
			return
		}
		ackReq.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(ackReq)
		cancel()
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode < 500 {
				return
			}
		}
		time.Sleep(time.Duration(attempt+1) * time.Second)
	}
}

func parseCIDRList(csv string) ([]*net.IPNet, error) {
	if strings.TrimSpace(csv) == "" {
		return nil, nil
	}
	var nets []*net.IPNet
	for _, raw := range strings.Split(csv, ",") {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			ip := net.ParseIP(s)
			if ip == nil {
				return nil, fmt.Errorf("invalid IP or CIDR: %s", s)
			}
			mask := net.CIDRMask(32, 32)
			if ip.To4() == nil {
				mask = net.CIDRMask(128, 128)
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: mask})
			continue
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %s: %w", s, err)
		}
		nets = append(nets, n)
	}
	return nets, nil
}

func extractTargetHost(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	for _, k := range []string{"host", "ldaps_host_port", "endpoint_url", "url", "base_url", "target_url"} {
		if v, _ := m[k].(string); strings.TrimSpace(v) != "" {
			v = strings.TrimSpace(v)
			if strings.Contains(v, "://") {
				if u, err := url.Parse(v); err == nil {
					return u.Hostname()
				}
			}
			if h, _, err := net.SplitHostPort(v); err == nil {
				return h
			}
			return v
		}
	}
	return ""
}

func checkRelayCIDRPolicy(ctx context.Context, allowed []*net.IPNet, host string) error {
	if len(allowed) == 0 || strings.TrimSpace(host) == "" {
		return nil
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(addrs) == 0 {
			return fmt.Errorf("relay target %s could not be resolved for CIDR policy check", host)
		}
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	}
	for _, ip := range ips {
		ok := false
		for _, n := range allowed {
			if n.Contains(ip) {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("relay target %s (%s) is outside --allowed-relay-cidrs", host, ip.String())
		}
	}
	return nil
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
				DialContext:     netguard.DialContext(10*time.Second, netguard.Options{BlockLoopback: true}),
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

// refreshTrustBundle fetches the current ca.crt (daily): a renewed server certificate or a new bootstrap CA reaches the
// agent before the server switches to it. The answer comes over the already verified mTLS connection.
func refreshTrustBundle(ctx context.Context, client *http.Client, cfg agentRunConfig) error {
	if cfg.caFile == "" {
		return nil // the agent uses the system roots (publicly trusted server certificate)
	}
	rCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rCtx, http.MethodGet, fmt.Sprintf("%s/agent/v1/%s/trust", cfg.serverURL, url.PathEscape(cfg.agentID)), nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server responded %s", resp.Status)
	}
	var out struct {
		CAPEM string `json:"ca_pem"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return err
	}
	if strings.Contains(out.CAPEM, "PRIVATE KEY") || !x509.NewCertPool().AppendCertsFromPEM([]byte(out.CAPEM)) {
		return errors.New("trust bundle contains no certificate")
	}
	if cur, err := os.ReadFile(cfg.caFile); err == nil && string(cur) == out.CAPEM {
		return nil
	}
	cfg.mtls.reloadCA([]byte(out.CAPEM))
	if os.Getenv("AUTOCERT_AGENT_CONTAINER") == "1" {
		return nil // read-only mount: kept in memory until the container is recreated
	}
	if err := writeAtomicFile(cfg.caFile, []byte(out.CAPEM), 0o644); err != nil {
		return err
	}
	log.Printf("trust bundle updated (%s)", cfg.caFile)
	return nil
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

type agentMTLSState struct {
	mu        sync.RWMutex
	cert      *tls.Certificate
	expiry    time.Time
	rootCAs   *x509.CertPool
	transport *http.Transport
	certFile  string
	keyFile   string
}

func (s *agentMTLSState) getClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.cert == nil {
		return nil, errors.New("no client certificate loaded")
	}
	return s.cert, nil
}

func (s *agentMTLSState) swap(pair *tls.Certificate) {
	var exp time.Time
	if len(pair.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(pair.Certificate[0]); err == nil {
			exp = leaf.NotAfter
		}
	}
	s.mu.Lock()
	s.cert = pair
	s.expiry = exp
	tr := s.transport
	s.mu.Unlock()
	if tr != nil {
		tr.CloseIdleConnections()
	}
}

func (s *agentMTLSState) reloadCA(pemBytes []byte) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return
	}
	s.mu.Lock()
	s.rootCAs = pool
	tr := s.transport
	s.mu.Unlock()
	if tr != nil {
		tr.CloseIdleConnections()
	}
}

func (s *agentMTLSState) notAfter() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.expiry
}

func (s *agentMTLSState) needsRenewal(threshold time.Duration) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.expiry.IsZero() && time.Until(s.expiry) < threshold
}

func buildMTLSClient(certFile, keyFile, caFile string) (*agentMTLSState, *http.Client, error) {
	state := &agentMTLSState{certFile: certFile, keyFile: keyFile}
	if certFile != "" && keyFile != "" {
		pair, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, nil, err
		}
		state.swap(&pair)
	}
	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, nil, err
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pemBytes)
		state.rootCAs = pool
	}
	netDialer := &net.Dialer{Timeout: 15 * time.Second}
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			state.mu.RLock()
			roots := state.rootCAs
			state.mu.RUnlock()
			host, _, _ := net.SplitHostPort(addr)
			tlsCfg := &tls.Config{
				MinVersion:           tls.VersionTLS13,
				ServerName:           host,
				RootCAs:              roots,
				GetClientCertificate: state.getClientCertificate,
			}
			d := &tls.Dialer{NetDialer: netDialer, Config: tlsCfg}
			return d.DialContext(ctx, network, addr)
		},
	}
	state.transport = tr
	return state, &http.Client{
		Timeout:       30 * time.Second,
		Transport:     tr,
		CheckRedirect: netguard.NoRedirects,
	}, nil
}

// rotatingLogWriter caps agent.log at maxBytes and rotates to agent.log.1.
type rotatingLogWriter struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	file     *os.File
	size     int64
}

func newRotatingLogWriter(path string, maxBytes int64) (*rotatingLogWriter, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	var sz int64
	if info, sErr := f.Stat(); sErr == nil {
		sz = info.Size()
	}
	return &rotatingLogWriter{path: path, maxBytes: maxBytes, file: f, size: sz}, nil
}

func (w *rotatingLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return len(p), nil
	}
	if w.maxBytes > 0 && w.size+int64(len(p)) > w.maxBytes {
		_ = w.file.Close()
		_ = os.Rename(w.path, w.path+".1")
		f, err := os.OpenFile(w.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			w.file = nil
			return 0, err
		}
		w.file = f
		w.size = 0
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingLogWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

// relayConnector returns the connector for a site-relay job: a module sent along with the job or a built-in one.
func relayConnector(builtin map[string]deploy.TargetConnector, connectorType string, manifest []byte) (deploy.TargetConnector, error) {
	if len(manifest) > 0 {
		m, err := modules.Parse(manifest)
		if err != nil {
			return nil, err
		}
		if modules.Code(m.ID) != connectorType {
			return nil, fmt.Errorf("module manifest %q does not match connector %q", modules.Code(m.ID), connectorType)
		}
		return &connectors.ModuleConnector{M: m}, nil
	}
	conn, ok := builtin[connectorType]
	if !ok {
		return nil, fmt.Errorf("unknown site-relay connector %q", connectorType)
	}
	return conn, nil
}
