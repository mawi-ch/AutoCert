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
		selfTest      = flag.Bool("self-test", false, "Führt den kryptografischen Selbsttest für das Auto-Update aus")
		serverURL     = flag.String("server", os.Getenv("AUTOCERT_SERVER_URL"), "AutoCert Agent-URL (Port 8446, z. B. https://autocert.intern.lan:8446)")
		agentID       = flag.String("agent-id", os.Getenv("AUTOCERT_AGENT_ID"), "Eindeutige Agent-UUID")
		clientCert    = flag.String("cert", os.Getenv("AUTOCERT_AGENT_CERT"), "mTLS Client-Zertifikat (PEM)")
		clientKey     = flag.String("key", os.Getenv("AUTOCERT_AGENT_KEY"), "mTLS Client-Private-Key (PEM)")
		caCert        = flag.String("ca", os.Getenv("AUTOCERT_CA_CERT"), "Root/Sub-CA Zertifikat zur Serverprüfung (PEM)")
		releasePubHex = flag.String("release-pubkey", os.Getenv("AUTOCERT_RELEASE_PUBKEY_HEX"), "Ed25519 Public Key für signierte Agent-Auto-Updates")
		pollInterval  = flag.Duration("interval", 20*time.Second, "Abfrageintervall für neue Aufträge (rein ausgehend)")
		serviceCmd    = flag.String("service", "", "Windows-Dienst verwalten: install (mit allen übrigen Parametern), uninstall, status")
	)
	flag.Parse()

	if *serviceCmd != "" {
		if err := handleServiceCommand(*serviceCmd); err != nil {
			log.Fatalf("Dienst-Befehl fehlgeschlagen: %v", err)
		}
		return
	}

	if *selfTest {
		fmt.Printf("autocert-agent %s (%s/%s) self-test OK\n", AgentVersion, runtime.GOOS, runtime.GOARCH)
		os.Exit(0)
	}

	if *serverURL == "" || *agentID == "" {
		log.Fatal("autocert-agent benötigt --server (oder AUTOCERT_SERVER_URL) und --agent-id (oder AUTOCERT_AGENT_ID)")
	}

	httpClient, err := buildMTLSClient(*clientCert, *clientKey, *caCert)
	if err != nil {
		log.Fatalf("mTLS-Konfiguration fehlgeschlagen: %v", err)
	}

	localInstaller := agent.NewLocalInstaller("")
	relayConnectors := map[string]deploy.TargetConnector{
		"fortigate":     &connectors.FortiGateConnector{},
		"fortimail":     &connectors.FortiMailConnector{},
		"fortipam":      &connectors.FortiPAMConnector{},
		"netscaler":     &connectors.NetScalerConnector{},
		"ssh_nginx":     &connectors.SSHWebserverConnector{ServerKind: "ssh_nginx"},
		"ssh_apache":    &connectors.SSHWebserverConnector{ServerKind: "ssh_apache"},
		"winrm":         &connectors.WinRMConnector{},
		"cloud_webhook": &connectors.CloudWebhookConnector{},
	}

	run := func(ctx context.Context) {
		runAgent(ctx, httpClient, strings.TrimRight(*serverURL, "/"), *agentID, *releasePubHex, *pollInterval, localInstaller, relayConnectors)
	}
	if winsvc.IsService() {
		// Ein Dienst hat keine Konsole: Protokoll neben die Zertifikate schreiben.
		// shortcut: die Datei wächst ohne Rotation, bei Bedarf auf Rotation umstellen.
		if *clientCert != "" {
			if f, err := os.OpenFile(filepath.Join(filepath.Dir(*clientCert), "agent.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
				log.SetOutput(f)
			}
		}
		if err := winsvc.Run(windowsServiceName, run); err != nil {
			log.Fatalf("Windows-Dienst Fehler: %v", err)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	run(ctx)
}

func runAgent(ctx context.Context, httpClient *http.Client, serverURL, agentID, releasePubHex string, pollInterval time.Duration,
	localInstaller *agent.LocalInstaller, relayConnectors map[string]deploy.TargetConnector) {
	log.Printf("AutoCert Agent %s (%s/%s) gestartet – verbinde rein ausgehend zu %s", AgentVersion, runtime.GOOS, runtime.GOARCH, serverURL)

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		pollAndExecuteJobs(ctx, httpClient, serverURL, agentID, releasePubHex, localInstaller, relayConnectors)
		select {
		case <-ctx.Done():
			log.Println("AutoCert Agent wird sauber beendet.")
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
		log.Printf("Poll-Warnung: %v", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("Poll-Warnung: Server antwortet %s", resp.Status)
		return
	}

	var jobs []store.AgentJob
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8*1024*1024)).Decode(&jobs); err != nil {
		log.Printf("Poll-Warnung: Antwort nicht lesbar: %v", err)
		return
	}

	for _, job := range jobs {
		ok := true
		msg := "ausgeführt"
		switch job.JobType {
		case "deploy_cert":
			var p struct {
				ConnectorType string            `json:"connector_type"`
				ExecutionMode string            `json:"execution_mode"`
				Config        json.RawMessage   `json:"config"`
				Credentials   json.RawMessage   `json:"credentials"`
				Bundle        deploy.CertBundle `json:"bundle"`
			}
			if uErr := json.Unmarshal(job.PayloadJSON, &p); uErr != nil {
				ok = false
				msg = uErr.Error()
			} else if p.ExecutionMode == "site_relay" {
				// Site-Relay-Modus im Kundennetz: führt FortiGate/FortiMail/FortiPAM/NetScaler/SSH lokal im LAN aus!
				if conn, exists := relayConnectors[p.ConnectorType]; exists {
					res, dErr := conn.Deploy(ctx, p.Bundle, p.Config, p.Credentials)
					if dErr != nil {
						ok = false
						msg = dErr.Error()
					} else {
						msg = res.Text(i18n.Default)
					}
				} else {
					ok = false
					msg = "unbekannter Site-Relay-Konnektor: " + p.ConnectorType
				}
			} else {
				// Lokale Tier-0/Tier-1 Installation (Windows DC, Exchange, NPS, RDS, IIS, Linux)
				res, iErr := localInstaller.Install(ctx, p.ConnectorType, p.Bundle, p.Config)
				if iErr != nil {
					ok = false
					msg = iErr.Error()
				} else {
					msg = res.Text(i18n.Default)
				}
			}

		case "publish_crl":
			// Lokaler CRL-Push ins Kunden-Active-Directory (LDAP-CDP) oder Kunden-SMB-Share via Site-Relay!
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
					msg = "CRL lokal im Mandantennetz veröffentlicht (" + p.PublisherType + ")"
				}
			}

		case "agent_update":
			if os.Getenv("AUTOCERT_AGENT_CONTAINER") == "1" {
				// Im Container ist die Programmdatei Teil des Images bzw. schreibgeschützt eingebunden.
				ok = false
				msg = "Agent läuft im Container: Update durch neues Image bzw. neue Programmdatei und Neustart des Containers"
			} else if releasePubHex == "" {
				ok = false
				msg = "kein Ed25519 Release-Public-Key konfiguriert"
			} else {
				var m updater.ReleaseManifest
				_ = json.Unmarshal(job.PayloadJSON, &m)
				pubBytes, _ := hex.DecodeString(releasePubHex)
				binResp, dErr := client.Get(m.DownloadURL)
				if dErr != nil {
					ok = false
					msg = dErr.Error()
				} else {
					newBin, _ := io.ReadAll(io.LimitReader(binResp.Body, 64*1024*1024))
					binResp.Body.Close()
					execPath, _ := os.Executable()
					if uErr := updater.ApplySignedAgentUpdate(ed25519.PublicKey(pubBytes), m, newBin, execPath); uErr != nil {
						ok = false
						msg = uErr.Error()
					} else {
						msg = "Signiertes Agent-Update installiert: " + m.Version
					}
				}
			}
		}

		log.Printf("Auftrag %s (%s): erfolgreich=%t – %s", job.ID, job.JobType, ok, msg)
		ackBody, _ := json.Marshal(map[string]any{"success": ok, "message": msg})
		ackURL := fmt.Sprintf("%s/agent/v1/%s/jobs/%s/ack", baseURL, agentID, job.ID)
		ackReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ackURL, bytes.NewReader(ackBody))
		ackReq.Header.Set("Content-Type", "application/json")
		if r, aErr := client.Do(ackReq); aErr == nil {
			r.Body.Close()
		}
	}
}

// handleServiceCommand richtet den Windows-Dienst ein. Bei install werden alle übrigen Parameter
// (mit absoluten Dateipfaden) in den Dienst übernommen, damit er ohne Konsole gleich startet.
func handleServiceCommand(action string) error {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "install":
		args := serviceArgs()
		if !hasFlag(args, "server") || !hasFlag(args, "agent-id") {
			return fmt.Errorf("install benötigt --server und --agent-id (sowie --cert, --key, --ca)")
		}
		return winsvc.Install(windowsServiceName, "AutoCert Agent",
			"AutoCert Agent – installiert Zertifikate lokal, verbindet nur ausgehend (mTLS, Port 8446)", true, args...)
	case "uninstall", "remove":
		return winsvc.Uninstall(windowsServiceName)
	case "status":
		return winsvc.Status(windowsServiceName)
	}
	return fmt.Errorf("unbekannter --service Befehl %q (erlaubt: install, uninstall, status)", action)
}

// serviceArgs übernimmt alle gesetzten Flags außer --service; Dateipfade werden absolut.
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
