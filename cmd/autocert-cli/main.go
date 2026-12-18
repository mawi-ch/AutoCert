package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/version"
)

func main() {
	var (
		apiURL   = flag.String("url", envOr("AUTOCERT_URL", "https://localhost:8443"), "AutoCert Admin API URL (Port 8443)")
		token    = flag.String("token", os.Getenv("AUTOCERT_TOKEN"), "Bearer session or API token")
		tenantID = flag.String("tenant", os.Getenv("AUTOCERT_TENANT_ID"), "Target tenant UUID")
		insecure = flag.Bool("insecure", false, "Accept the self-signed bootstrap certificate during initial setup")
	)
	flag.Parse()

	args := flag.Args()
	if len(args) == 0 {
		printUsage()
		os.Exit(1)
	}

	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: *insecure},
		},
	}
	base := strings.TrimRight(*apiURL, "/")

	call := func(method, path string, body any) {
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, base+path, rdr)
		if err != nil {
			fatalf("Error: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		if *token != "" {
			req.Header.Set("Authorization", "Bearer "+*token)
		}
		if *tenantID != "" {
			req.Header.Set("X-Tenant-ID", *tenantID)
		}
		resp, err := client.Do(req)
		if err != nil {
			fatalf("connection error to %s: %v", base, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var pretty bytes.Buffer
		if json.Indent(&pretty, raw, "", "  ") == nil {
			fmt.Println(pretty.String())
		} else {
			fmt.Println(string(raw))
		}
		if resp.StatusCode >= 400 {
			os.Exit(2)
		}
	}

	switch args[0] {
	case "version":
		fmt.Printf("autocert-cli %s\n", version.Version)
	case "system-info":
		call(http.MethodGet, "/api/v1/system/info", nil)
	case "login":
		if len(args) < 3 {
			fatalf("Usage: autocert-cli login <username> <password> [totp]")
		}
		totp := ""
		if len(args) >= 4 {
			totp = args[3]
		}
		call(http.MethodPost, "/api/v1/auth/login", map[string]string{
			"username":  args[1],
			"password":  args[2],
			"totp_code": totp,
		})
	case "tenants":
		call(http.MethodGet, "/api/v1/tenants", nil)
	case "create-tenant":
		if len(args) < 4 {
			fatalf("Usage: autocert-cli create-tenant <slug> <name> <email>")
		}
		call(http.MethodPost, "/api/v1/tenants", map[string]string{
			"slug": args[1], "name": args[2], "contact_email": args[3],
		})
	case "cas":
		call(http.MethodGet, "/api/v1/pki/cas", nil)
	case "certs":
		call(http.MethodGet, "/api/v1/certificates", nil)
	case "revoke":
		if len(args) < 2 {
			fatalf("Usage: autocert-cli revoke <cert-id>")
		}
		call(http.MethodPost, "/api/v1/certificates/"+args[1]+"/revoke", map[string]int{"reason": 1})
	case "targets":
		call(http.MethodGet, "/api/v1/targets", nil)
	case "deploy":
		if len(args) < 2 {
			fatalf("Usage: autocert-cli deploy <target-id>")
		}
		call(http.MethodPost, "/api/v1/targets/"+args[1]+"/deploy", nil)
	case "probe":
		if len(args) < 3 {
			fatalf("Usage: autocert-cli probe <host> <port> [https|ldaps|smtp_starttls|imaps|rdp_tls]")
		}
		proto := "https"
		if len(args) >= 4 {
			proto = args[3]
		}
		var port int
		_, _ = fmt.Sscanf(args[2], "%d", &port)
		call(http.MethodPost, "/api/v1/monitoring/probe", map[string]any{
			"host": args[1], "port": port, "protocol": proto,
		})
	case "monitoring":
		call(http.MethodGet, "/api/v1/monitoring/summary", nil)
	case "backup-verify":
		if len(args) < 2 {
			fatalf("Usage: backup-verify <file.enc>")
		}
		if err := backupVerify(args[1]); err != nil {
			fatalf("%v", err)
		}
	case "backup-extract":
		if len(args) < 3 {
			fatalf("Usage: backup-extract <file.enc> <output.json>")
		}
		if err := backupExtract(args[1], args[2]); err != nil {
			fatalf("%v", err)
		}
	case "backup-restore":
		if len(args) < 2 {
			fatalf("Usage: backup-restore <file.acbk> [data directory]")
		}
		dataDir := envOr("AUTOCERT_DATA_DIR", "./data")
		if len(args) > 2 {
			dataDir = args[2]
		}
		pw, err := backupPassword()
		if err == nil {
			err = backupRestore(args[1], dataDir, pw)
		}
		if err != nil {
			fatalf("%v", err)
		}
	case "audit-verify":
		call(http.MethodGet, "/api/v1/audit/verify", nil)
	case "audit-archive-verify":
		if len(args) < 2 {
			fatalf("Usage: audit-archive-verify <archive.json> [<next archive.json> ...]")
		}
		if err := auditArchiveVerify(args[1:]); err != nil {
			fatalf("%v", err)
		}
	case "rotate-kek":
		if err := rotateKEK(args[1:]); err != nil {
			fatalf("%v", err)
		}
	case "agent-release-sign":
		if len(args) < 4 {
			fatalf("Usage: agent-release-sign <keyfile> <version> <agent binaries…>")
		}
		if err := agentReleaseSign(args[1], args[2], args[3:]); err != nil {
			fatalf("%v", err)
		}
	case "module-keygen", "module-sign", "module-check", "module-test", "module-pack", "module-catalog":
		var err error
		switch {
		case args[0] == "module-keygen" && len(args) == 2:
			err = moduleKeygen(args[1])
		case args[0] == "module-sign" && len(args) == 3:
			err = moduleSign(args[1], args[2])
		case args[0] == "module-check" && len(args) == 2:
			err = moduleCheck(args[1])
		case args[0] == "module-test" && len(args) == 2:
			err = moduleTest(args[1])
		case args[0] == "module-pack" && len(args) == 3:
			err = modulePack(args[1], args[2])
		case args[0] == "module-catalog" && len(args) == 2:
			err = moduleCatalog(args[1])
		default:
			fatalf("Usage: module-keygen <keyfile> | module-sign <keyfile> <module.json> | module-check <module.json> | module-test <dir> | module-pack <dir> <outdir> | module-catalog <outdir>")
		}
		if err != nil {
			fatalf("%v", err)
		}
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`AutoCert CLI – multi-tenant PKI & certificate control

Commands:
  login <user> <pass> [totp]          Sign in & fetch a bearer token
  tenants                             List all permitted tenants
  create-tenant <slug> <name> <mail>  Create a new isolated tenant (own DEK)
  cas                                 Show internal root & issuing sub-CAs
  certs                               Show managed certificates
  revoke <cert-id>                    Revoke a certificate & push the CRL immediately
  targets                             Show target systems
  deploy <target-id>                  Start an immediate certificate rollout to a target system
  probe <host> <port> [proto]         Run an active live TLS/STARTTLS/LDAPS/RDP check
  monitoring                          Fetch the PRTG / Checkmk / Zabbix JSON summary
  audit-verify                        Verify the cryptographic SHA-256 audit hash chain
  audit-archive-verify <file>...      Verify audit archive files offline, oldest first (MACs with AUTOCERT_MASTER_KEY_FILE)
  backup-verify <file.enc>            Decrypt and verify a backup offline (AUTOCERT_MASTER_KEY_FILE)
  backup-extract <file.enc> <out>     Decrypt a backup and store it as JSON (0600)
  backup-restore <file.acbk> [dir]    Restore a backup download into an empty data directory (server stopped;
                                      password from AUTOCERT_BACKUP_PASSWORD_FILE or stdin)
  rotate-kek [--data-dir] [--key-file] Rotate the master KEK offline (server stopped) & re-sign audit chain
  module-check <module.json>          Check a module locally (same rules as the server)
  module-test <dir>                   Run module.test.json of a module folder against a mock server
  module-pack <dir> <outdir>          Write <id>.zip of a module folder (module.json, .sig, README.md)
  module-catalog <outdir>             Write catalog.json for all module ZIPs in outdir
  module-keygen <keyfile>             Create an Ed25519 key for module publishers (prints the public key)
  module-sign <keyfile> <module.json> Check module.json and write module.json.sig next to it
  agent-release-sign <keyfile> <version> <agent binaries…>
                                      Sign agent binaries, write agent-release.json (release workflow;
                                      a key from module-keygen)`)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func fatalf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(1)
}
