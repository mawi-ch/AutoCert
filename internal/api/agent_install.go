package api

import (
	"fmt"
	"strings"
)

func linuxBinaryForArch(osArch string) string {
	if strings.EqualFold(strings.TrimSpace(osArch), "linux/arm64") {
		return "autocert-agent-linux-arm64"
	}
	return "autocert-agent-linux-amd64"
}

// agentInstallScripts creates one install script each for Windows and Linux (amd64 default).
func agentInstallScripts(name, serverURL, agentID, certPEM, keyPEM, chainPEM string) (win, linux string) {
	return agentInstallScriptsForArch(name, serverURL, agentID, "linux/amd64", certPEM, keyPEM, chainPEM)
}

// agentInstallScriptsForArch creates hardened install scripts for Windows (amd64) and Linux (amd64/arm64).
func agentInstallScriptsForArch(name, serverURL, agentID, osArch, certPEM, keyPEM, chainPEM string) (win, linux string) {
	pem := func(s string) string { return strings.TrimSpace(strings.ReplaceAll(s, "\r", "")) }
	cert, key, chain := pem(certPEM), pem(keyPEM), pem(chainPEM)
	if chain == "" {
		chain = cert
	}
	// Agent name only as a comment; line breaks would break the script.
	label := strings.Map(func(r rune) rune {
		if r < 0x20 {
			return ' '
		}
		return r
	}, name)
	linuxBin := linuxBinaryForArch(osArch)

	win = fmt.Sprintf(`#Requires -RunAsAdministrator
# AutoCert Agent "%[1]s" – installation as Windows service "AutoCertAgent".
# Run in the folder containing autocert-agent-windows-amd64.exe:
#   powershell -ExecutionPolicy Bypass -File .\install-agent.ps1
# This script contains the agent's private key: delete it after the installation.
$ErrorActionPreference = "Stop"
$dir = "C:\ProgramData\AutoCert"
$exeName = "autocert-agent-windows-amd64.exe"
$src = Join-Path $PSScriptRoot $exeName
if (-not (Test-Path -LiteralPath $src)) { throw "$exeName not found - place it next to this script." }
New-Item -ItemType Directory -Force -Path $dir | Out-Null
# Only SYSTEM and administrators may read the folder (and thus the key).
icacls $dir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
Set-Content -LiteralPath "$dir\agent.crt" -Encoding ascii -Value @'
%[4]s
'@
Set-Content -LiteralPath "$dir\agent.key" -Encoding ascii -Value @'
%[5]s
'@
Set-Content -LiteralPath "$dir\ca.crt" -Encoding ascii -Value @'
%[6]s
'@
icacls "$dir\agent.key" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" | Out-Null
$exe = Join-Path $dir $exeName
if (Get-Service -Name AutoCertAgent -ErrorAction SilentlyContinue) {
    & $exe --service uninstall | Out-Null
    Start-Sleep -Seconds 2
}
Copy-Item -LiteralPath $src -Destination $exe -Force
& $exe --server "%[2]s" --agent-id "%[3]s" --cert "$dir\agent.crt" --key "$dir\agent.key" --ca "$dir\ca.crt" --service install
if ($LASTEXITCODE -ne 0) { throw "Service installation failed." }
Write-Host "AutoCert Agent runs as service 'AutoCertAgent'. Log: $dir\agent.log"
`, label, serverURL, agentID, cert, key, chain)

	linux = fmt.Sprintf(`#!/bin/sh
# AutoCert Agent "%[1]s" – installation as systemd service "autocert-agent".
# Run in the folder containing %[7]s:  sudo sh ./install-agent.sh
# This script contains the agent's private key: delete it after the installation.
set -eu
[ "$(id -u)" = 0 ] || { echo "Please run as root."; exit 1; }
BIN=%[7]s
SRC="$(dirname "$0")/$BIN"
[ -f "$SRC" ] || { echo "$BIN not found - place it next to this script."; exit 1; }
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
chmod 644 /etc/autocert/agent.crt /etc/autocert/ca.crt
chmod 600 /etc/autocert/agent.key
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
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=/etc/autocert /etc/ssl /etc/pki /etc/nginx /etc/apache2 /etc/httpd /etc/haproxy /etc/postfix /etc/dovecot /var/www /srv /var/lib/autocert /opt/autocert

[Install]
WantedBy=multi-user.target
AUTOCERT_UNIT
systemctl daemon-reload
systemctl enable autocert-agent
systemctl restart autocert-agent
echo "AutoCert Agent runs as service autocert-agent (journalctl -u autocert-agent)."
`, label, serverURL, agentID, cert, key, chain, linuxBin)
	return win, linux
}

// agentComposeFile creates a docker-compose.yml (amd64 default).
func agentComposeFile(name, serverURL, agentID, certPEM, keyPEM, chainPEM string) string {
	return agentComposeFileForArch(name, serverURL, agentID, "linux/amd64", certPEM, keyPEM, chainPEM)
}

// agentComposeFileForArch creates a hardened docker-compose.yml that runs the Linux agent in a distroless container.
func agentComposeFileForArch(name, serverURL, agentID, osArch, certPEM, keyPEM, chainPEM string) string {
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
	linuxBin := linuxBinaryForArch(osArch)
	return fmt.Sprintf(`# AutoCert Agent "%[1]s" as a container – for site relay and file drop into mounted folders.
# In the same folder: %[7]s (chmod +x). Start: docker compose up -d
# This file contains the agent's private key: restrict access (chmod 600).
services:
  autocert-agent:
    image: gcr.io/distroless/static-debian12:nonroot
    entrypoint: ["/autocert-agent"]
    restart: unless-stopped
    user: "65532:65532"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp:size=64m,noexec,nosuid,nodev
    environment:
      AUTOCERT_SERVER_URL: %[2]q
      AUTOCERT_AGENT_ID: %[3]q
      AUTOCERT_AGENT_CERT: /run/autocert/agent.crt
      AUTOCERT_AGENT_KEY: /run/autocert/agent.key
      AUTOCERT_CA_CERT: /run/autocert/ca.crt
      AUTOCERT_AGENT_CONTAINER: "1"
    volumes:
      - ./%[7]s:/autocert-agent:ro
      # File drop (target system "Linux server"): mount the target folder; it must be writable for UID 65532 (chown 65532), e.g.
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
`, label, serverURL, agentID, indent(certPEM), indent(keyPEM), indent(chainPEM), linuxBin)
}
