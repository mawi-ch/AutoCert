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
		token    = flag.String("token", os.Getenv("AUTOCERT_TOKEN"), "Bearer Sitzungs- oder API-Token")
		tenantID = flag.String("tenant", os.Getenv("AUTOCERT_TENANT_ID"), "Ziel-Mandanten-UUID")
		insecure = flag.Bool("insecure", false, "Selbstsigniertes Bootstrap-Zertifikat beim Erstsetup akzeptieren")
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
			fatalf("Fehler: %v", err)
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
			fatalf("Verbindungsfehler zu %s: %v", base, err)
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
			fatalf("Verwendung: autocert-cli login <username> <password> [totp]")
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
			fatalf("Verwendung: autocert-cli create-tenant <slug> <name> <email>")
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
			fatalf("Verwendung: autocert-cli revoke <cert-id>")
		}
		call(http.MethodPost, "/api/v1/certificates/"+args[1]+"/revoke", map[string]int{"reason": 1})
	case "targets":
		call(http.MethodGet, "/api/v1/targets", nil)
	case "deploy":
		if len(args) < 2 {
			fatalf("Verwendung: autocert-cli deploy <target-id>")
		}
		call(http.MethodPost, "/api/v1/targets/"+args[1]+"/deploy", nil)
	case "probe":
		if len(args) < 3 {
			fatalf("Verwendung: autocert-cli probe <host> <port> [https|ldaps|smtp_starttls|imaps|rdp_tls]")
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
			fatalf("Aufruf: backup-verify <datei.enc>")
		}
		if err := backupVerify(args[1]); err != nil {
			fatalf("%v", err)
		}
	case "backup-extract":
		if len(args) < 3 {
			fatalf("Aufruf: backup-extract <datei.enc> <ausgabe.json>")
		}
		if err := backupExtract(args[1], args[2]); err != nil {
			fatalf("%v", err)
		}
	case "backup-restore":
		if len(args) < 2 {
			fatalf("Aufruf: backup-restore <datei.acbk> [datenverzeichnis]")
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
	case "module-keygen", "module-sign", "module-check":
		var err error
		switch {
		case args[0] == "module-keygen" && len(args) == 2:
			err = moduleKeygen(args[1])
		case args[0] == "module-sign" && len(args) == 3:
			err = moduleSign(args[1], args[2])
		case args[0] == "module-check" && len(args) == 2:
			err = moduleCheck(args[1])
		default:
			fatalf("Aufruf: module-keygen <schlüssel> | module-sign <schlüssel> <module.json> | module-check <module.json>")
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
	fmt.Println(`AutoCert CLI – Mandantenfähige PKI- & Zertifikatssteuerung

Befehle:
  login <user> <pass> [totp]          Anmelden & Bearer-Token abrufen
  tenants                             Alle berechtigten Mandanten auflisten
  create-tenant <slug> <name> <mail>  Neuen isolierten Mandanten (eigener DEK, isoliert) anlegen
  cas                                 Interne Root- & Issuing Sub-CAs anzeigen
  certs                               Verwaltete Zertifikate anzeigen
  revoke <cert-id>                    Zertifikat widerrufen & sofortigen CRL-Push auslösen
  targets                             Zielsysteme anzeigen
  deploy <target-id>                  Sofortigen Zertifikats-Rollout auf Zielsystem starten
  probe <host> <port> [proto]         Aktiven Live-TLS/STARTTLS/LDAPS/RDP Check ausführen
  monitoring                          PRTG / Checkmk / Zabbix JSON-Zusammenfassung abrufen
  audit-verify                        Kryptografische SHA-256 Audit-Hashkette verifizieren
  backup-verify <datei.enc>           Backup offline entschlüsseln und prüfen (AUTOCERT_MASTER_KEY_FILE)
  backup-extract <datei.enc> <out>    Backup entschlüsseln und als JSON ablegen (0600)
  backup-restore <datei.acbk> [dir]   Backup-Download in leeres Datenverzeichnis wiederherstellen (Server gestoppt;
                                      Passwort aus AUTOCERT_BACKUP_PASSWORD_FILE oder stdin)
  module-check <module.json>          Modul lokal prüfen (gleiche Regeln wie der Server)
  module-keygen <schlüsseldatei>      Ed25519-Schlüssel für Modul-Herausgeber erzeugen (gibt den öffentlichen aus)
  module-sign <schlüssel> <module.json>  module.json prüfen und module.json.sig daneben schreiben`)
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
