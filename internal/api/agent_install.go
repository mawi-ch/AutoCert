package api

import (
	"fmt"
	"strings"
)

// agentInstallScripts erzeugt je ein Installationsskript für Windows und Linux. Die Skripte enthalten
// Client-Zertifikat, Schlüssel und CA-Kette und richten den Agent als Dienst ein; die Programmdatei
// muss neben dem Skript liegen (der Download braucht eine Sitzung, die der Zielserver nicht hat).
func agentInstallScripts(name, serverURL, agentID, certPEM, keyPEM, chainPEM string) (win, linux string) {
	pem := func(s string) string { return strings.TrimSpace(strings.ReplaceAll(s, "\r", "")) }
	cert, key, chain := pem(certPEM), pem(keyPEM), pem(chainPEM)
	if chain == "" {
		chain = cert
	}
	// Agent-Name nur als Kommentar; Zeilenumbrüche würden das Skript brechen.
	label := strings.Map(func(r rune) rune {
		if r < 0x20 {
			return ' '
		}
		return r
	}, name)

	win = fmt.Sprintf(`#Requires -RunAsAdministrator
# AutoCert Agent „%[1]s“ – Installation als Windows-Dienst „AutoCertAgent“.
# Aufruf im Ordner mit autocert-agent-windows-amd64.exe:
#   powershell -ExecutionPolicy Bypass -File .\install-agent.ps1
# Dieses Skript enthält den privaten Schlüssel des Agents: nach der Installation löschen.
$ErrorActionPreference = "Stop"
$dir = "C:\ProgramData\AutoCert"
$exeName = "autocert-agent-windows-amd64.exe"
$src = Join-Path $PSScriptRoot $exeName
if (-not (Test-Path $src)) { throw "$exeName nicht gefunden - bitte neben dieses Skript legen." }
New-Item -ItemType Directory -Force -Path $dir | Out-Null
# Nur SYSTEM und Administratoren dürfen den Ordner (und damit den Schlüssel) lesen.
icacls $dir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
Set-Content -Path "$dir\agent.crt" -Encoding ascii -Value @'
%[4]s
'@
Set-Content -Path "$dir\agent.key" -Encoding ascii -Value @'
%[5]s
'@
Set-Content -Path "$dir\ca.crt" -Encoding ascii -Value @'
%[6]s
'@
$exe = Join-Path $dir $exeName
if (Get-Service -Name AutoCertAgent -ErrorAction SilentlyContinue) {
    & $exe --service uninstall | Out-Null
    Start-Sleep -Seconds 2
}
Copy-Item $src $exe -Force
& $exe --server "%[2]s" --agent-id "%[3]s" --cert "$dir\agent.crt" --key "$dir\agent.key" --ca "$dir\ca.crt" --service install
if ($LASTEXITCODE -ne 0) { throw "Dienst-Installation fehlgeschlagen." }
Write-Host "AutoCert Agent läuft als Dienst 'AutoCertAgent'. Protokoll: $dir\agent.log"
`, label, serverURL, agentID, cert, key, chain)

	linux = fmt.Sprintf(`#!/bin/sh
# AutoCert Agent „%[1]s“ – Installation als systemd-Dienst „autocert-agent“.
# Aufruf im Ordner mit autocert-agent-linux-amd64:  sudo sh ./install-agent.sh
# Dieses Skript enthält den privaten Schlüssel des Agents: nach der Installation löschen.
set -eu
[ "$(id -u)" = 0 ] || { echo "Bitte als root ausführen."; exit 1; }
BIN=autocert-agent-linux-amd64
SRC="$(dirname "$0")/$BIN"
[ -f "$SRC" ] || { echo "$BIN nicht gefunden - bitte neben dieses Skript legen."; exit 1; }
install -d -m 700 /etc/autocert
umask 077
cat > /etc/autocert/agent.crt <<'AUTOCERT_PEM'
%[4]s
AUTOCERT_PEM
cat > /etc/autocert/agent.key <<'AUTOCERT_PEM'
%[5]s
AUTOCERT_PEM
cat > /etc/autocert/ca.crt <<'AUTOCERT_PEM'
%[6]s
AUTOCERT_PEM
umask 022
install -m 755 "$SRC" /usr/local/bin/autocert-agent
cat > /etc/systemd/system/autocert-agent.service <<'AUTOCERT_UNIT'
[Unit]
Description=AutoCert Agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/autocert-agent --server=%[2]s --agent-id=%[3]s --cert=/etc/autocert/agent.crt --key=/etc/autocert/agent.key --ca=/etc/autocert/ca.crt
Restart=always
RestartSec=30

[Install]
WantedBy=multi-user.target
AUTOCERT_UNIT
systemctl daemon-reload
systemctl enable autocert-agent
systemctl restart autocert-agent
echo "AutoCert Agent läuft als Dienst autocert-agent (journalctl -u autocert-agent)."
`, label, serverURL, agentID, cert, key, chain)
	return win, linux
}

// agentComposeFile erzeugt eine docker-compose.yml, die den Linux-Agent in einem schlanken Container startet.
// Zertifikat, Schlüssel und Kette stehen als Compose-Configs in der Datei; die Programmdatei liegt daneben.
func agentComposeFile(name, serverURL, agentID, certPEM, keyPEM, chainPEM string) string {
	indent := func(s string) string {
		s = strings.TrimSpace(strings.ReplaceAll(s, "\r", ""))
		return "      " + strings.ReplaceAll(s, "\n", "\n      ")
	}
	if strings.TrimSpace(chainPEM) == "" {
		chainPEM = certPEM
	}
	label := strings.Map(func(r rune) rune {
		if r < 0x20 {
			return ' '
		}
		return r
	}, name)
	return fmt.Sprintf(`# AutoCert Agent „%[1]s“ als Container – für Site-Relay und Dateiablage in eingebundene Ordner.
# Im selben Ordner: autocert-agent-linux-amd64 (chmod +x). Start: docker compose up -d
# Diese Datei enthält den privaten Schlüssel des Agents: Zugriff einschränken (chmod 600).
services:
  autocert-agent:
    image: gcr.io/distroless/static-debian12:nonroot
    entrypoint: ["/autocert-agent"]
    restart: unless-stopped
    environment:
      AUTOCERT_SERVER_URL: %[2]q
      AUTOCERT_AGENT_ID: %[3]q
      AUTOCERT_AGENT_CERT: /run/autocert/agent.crt
      AUTOCERT_AGENT_KEY: /run/autocert/agent.key
      AUTOCERT_CA_CERT: /run/autocert/ca.crt
      AUTOCERT_AGENT_CONTAINER: "1"
    volumes:
      - ./autocert-agent-linux-amd64:/autocert-agent:ro
      # Dateiablage (Zielsystem „Linux-Server“): Zielordner einbinden; er muss für UID 65532 beschreibbar sein (chown 65532), z. B.
      # - /srv/nginx/certs:/certs
    configs:
      - source: agent_crt
        target: /run/autocert/agent.crt
      - source: agent_key
        target: /run/autocert/agent.key
      - source: ca_crt
        target: /run/autocert/ca.crt

configs:
  agent_crt:
    content: |
%[4]s
  agent_key:
    content: |
%[5]s
  ca_crt:
    content: |
%[6]s
`, label, serverURL, agentID, indent(certPEM), indent(keyPEM), indent(chainPEM))
}
