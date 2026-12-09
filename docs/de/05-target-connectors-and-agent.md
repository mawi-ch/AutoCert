# 05 – Zielsystem-Konnektoren, Windows/Linux-Agent & Site-Relay

> **Stand `0.5.0-alpha`:** Alle 14 Zielsystem-Konnektoren sowie das 1-Klick Agent-Onboarding inkl. Binary-Download (`autocert-agent-windows-amd64.exe` & `autocert-agent-linux-amd64`) und mTLS-Client-Zertifikatserzeugung sind vollständig über den Reiter **„Zielsysteme & Live-Scan“** in der WebGUI (ohne manuelles JSON) bedienbar.

## 1. Übersicht der Verteilmodelle

Wie die drei Modelle im Netzwerk zusammenspielen (Segmente, Filialen, Firewall-Freigaben) und wann ein Standard-ACME-Client die bessere Wahl ist, zeigt die Netzwerkkarte in Kapitel 1.

1. **`direct` (Agentless Push):** AutoCert installiert das Zertifikat direkt per HTTPS-REST-API oder SSH (ideal für Appliances im selben Netz/VPN).
2. **`site_relay` (anderes Netzwerk – Segment, Filiale, Partner- oder Kundennetz – auch ohne VPN und ohne eingehende Firewall-Ports):** Ein einziger `autocert-agent` in diesem Netz verbindet sich **rein ausgehend** per HTTPS/mTLS zu Port `8446` (Agent-Listener, mTLS-Client-Zertifikat Pflicht) und führt dort lokal im LAN die Push-Konnektoren (FortiGate, FortiMail, FortiPAM, NetScaler, NGINX/Apache) sowie AD-CRL-Updates aus.
3. **`agent_local` (Tier-0/Tier-1 Schutz):** Der `autocert-agent` läuft lokal als Windows-Dienst auf Domain Controllern, Exchange-, NPS- oder RDS-Servern. **AutoCert speichert keinerlei Domain-Admin-Zugangsdaten!**

---

**Agent-Authentisierung:** Beim Anlegen eines Agenten ist die Wahl einer ausstellenden CA Pflicht – AutoCert stellt ein eigenes mTLS-Client-Zertifikat aus. Auf Port `8446` wird jeder Aufruf geprüft: Zertifikatskette gegen die Mandanten-CAs (EKU `clientAuth`), Widerrufsstatus und Bindung des Zertifikats-Fingerabdrucks an die Agent-ID im URL-Pfad. Job-Nutzlasten (Private Key, Zugangsdaten) liegen verschlüsselt im Ruhezustand, werden erst bei der Auslieferung entschlüsselt und nach der Quittierung gelöscht; nie abgeholte Jobs verfallen nach 24 h.

---

## 2. Konfiguration & Minimalberechtigungen der Konnektoren

### FortiGate (`fortigate`)
- **Minimal-Berechtigung:** Eigener REST-API-Admin auf der FortiGate mit Admin-Profil: `System -> Configuration (Read/Write)` & `VPN (Read/Write)` sowie Trusted-Hosts-Einschränkung auf AutoCert bzw. den Site-Relay-Agenten.
- **Konfiguration (`config`):**
  ```json
  {
    "base_url": "https://fw01.kunde.lan:8443",
    "vdom": "root",
    "bind_sslvpn": true,
    "bind_admin_gui": true,
    "bind_vip_names": ["VIP-Webmail"]
  }
  ```
- **Credentials (`credentials`):** `{"api_token": "<FortiOS-REST-Token>"}`

### FortiMail (`fortimail`)
- Importiert das Zertifikat über `/api/v1/CertLocal/...` und aktiviert es optional als Standard-SMTP/STARTTLS- und Webmail-Zertifikat.
- **Konfiguration:** `{"base_url": "https://mailgw.kunde.lan", "set_default_smtp": true}`

### FortiPAM (`fortipam`)
- Aktualisiert das lokale Zertifikat über `/api/v2/monitor/vpn-certificate/local/import` und bindet Admin-GUI sowie PAM/ZTNA-Webportal um.
- **Konfiguration:** `{"base_url": "https://pam.kunde.lan", "bind_admin_gui": true, "bind_pam_gateway": true}`

### Citrix NetScaler / ADC (`netscaler`)
- Nutzt die **NITRO v1 REST-API**: Lädt `.crt` und `.key` nach `/nsconfig/ssl/`, führt `sslcertkey?action=update` unter Beibehaltung aller aktiven Load-Balancing-/Gateway-vServer-Bindings aus und speichert via `nsconfig?action=save`.
- **Konfiguration:** `{"base_url": "https://adc01.kunde.lan", "certkey_name": "wildcard_kunde_ch", "save_config": true}`
- **Credentials:** `{"username": "svc_autocert", "password": "..."}`

### NGINX & Apache (`ssh_nginx` / `ssh_apache`)
- Überträgt Zertifikat & Schlüssel atomar mit Dateirecht `0600`, prüft vorab per `sudo nginx -t` bzw. `sudo apachectl configtest` und rollt bei fehlerhafter Konfiguration automatisch auf das vorherige Zertifikat zurück!
- **Konfiguration:** `{"host": "10.0.20.15", "port": 22, "user": "autocert", "fullchain_path": "/etc/nginx/ssl/fullchain.pem", "privkey_path": "/etc/nginx/ssl/privkey.pem"}`

---


### Windows Server ohne Agent (`winrm`)
Installiert das Zertifikat über WinRM (WS-Management über HTTPS, Port 5986) direkt vom AutoCert-Server aus – ohne Software auf dem Windows-Server. Übertragen wird ein PFX mit Einmalpasswort; der private Schlüssel liegt nie als Klartext-Datei auf dem Server, die Temp-Datei wird nach dem Import gelöscht. Danach bindet AutoCert das Zertifikat je nach Auswahl an eine IIS-Website oder an RDP, oder importiert es nur in `LocalMachine\My`.

**Vorbereitung auf dem Windows-Server (einmalig, PowerShell als Administrator):**
```powershell
winrm quickconfig -transport:https    # HTTPS-Listener mit dem Maschinenzertifikat
New-NetFirewallRule -DisplayName "WinRM HTTPS" -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow
```
Ohne Maschinenzertifikat kann ein selbstsigniertes dienen (`New-SelfSignedCertificate -DnsName <fqdn> -CertStoreLocation Cert:\LocalMachine\My`, dann `winrm create winrm/config/Listener?Address=*+Transport=HTTPS '@{Hostname="<fqdn>";CertificateThumbprint="<thumbprint>"}'`). Dann im Zielsystem den **SHA-256-Fingerabdruck** dieses Zertifikats eintragen (`certutil -store My <thumbprint>` zeigt ihn als „Zertifikathash(sha256)“); AutoCert prüft die Verbindung dann gegen genau dieses Zertifikat.

**In AutoCert:** Verteilung › Zielsysteme › Kategorie „Windows/Linux“ › „Windows Server per WinRM (ohne Agent)“. Zugangsdaten: ein Konto mit lokalen Administratorrechten auf dem Server (Domänenkonto `FIRMA\benutzer` bzw. `benutzer@firma.ch` oder lokales Konto). Die Anmeldung erfolgt per NTLM innerhalb von HTTPS; Basic-Anmeldung wird nie verwendet. Liegt der Server in einem anderen Netz, führt ein Site-Relay-Agent die Verbindung aus.

**Agent oder WinRM?**
- **Agent:** keine gespeicherten Zugangsdaten, keine eingehenden Ports auf dem Server, unterstützt zusätzlich Exchange, NPS und Domain Controller. Empfohlen für Tier-0-Systeme.
- **WinRM:** keine Installation, aber AutoCert speichert (verschlüsselt) ein Konto mit Administratorrechten und braucht Port 5986 zum Server.

---

### Weitere Konnektoren
Proxmox VE / PBS, VMware vCenter / ESXi, Palo Alto PAN-OS, HAProxy, Kemp LoadMaster, Sophos SFOS, Synology DSM, F5 BIG-IP sowie eine signierte Cloud-/Webhook-Schnittstelle stehen als geführte Vorlagen bereit; die benötigten Felder zeigt das WebGUI an.

---

## 3. Windows Tier-0/Tier-1 Installation über `autocert-agent`

Der einfachste Weg führt über die Oberfläche: **Verteilung › Agenten › Agent registrieren**. Danach bietet AutoCert drei Downloads an: das Programm, ein Installationsskript (`install-agent.ps1` bzw. `install-agent.sh` mit Zertifikat, Schlüssel und CA-Kette) und den passenden Befehl. Beide Dateien in einen Ordner legen und dort ausführen:

```powershell
# PowerShell als Administrator
powershell -ExecutionPolicy Bypass -File .\install-agent.ps1
```

Das Skript legt alles unter `C:\ProgramData\AutoCert\` ab (nur SYSTEM und Administratoren haben Zugriff) und richtet den Dienst **AutoCertAgent** mit Autostart und automatischem Neustart ein. Das Protokoll steht in `C:\ProgramData\AutoCert\agent.log`. Das Skript enthält den privaten Schlüssel des Agents – nach der Installation löschen.

Manuell geht es auch: Die Dateien `agent.crt`, `agent.key` und `ca.crt` ablegen und den Dienst mit dem Agent selbst einrichten (`--service install` übernimmt alle übrigen Parameter):

```powershell
C:\ProgramData\AutoCert\autocert-agent-windows-amd64.exe --server https://autocert.firma.ch:8446 --agent-id <UUID> --cert C:\ProgramData\AutoCert\agent.crt --key C:\ProgramData\AutoCert\agent.key --ca C:\ProgramData\AutoCert\ca.crt --service install
# Entfernen: autocert-agent-windows-amd64.exe --service uninstall
```

Der Agent braucht **keine Zugangsdaten**: Er meldet sich mit seinem Client-Zertifikat (mTLS) an und läuft als LocalSystem. Unter Linux richtet `install-agent.sh` einen systemd-Dienst `autocert-agent` ein.

Unterstützte lokale Windows-Module (Speicher-Import ohne Klartext-Keydateien auf Disk):
- **`agent_windows_dc`:** Installiert das Zertifikat (Profil `domain_controller` inkl. Kerberos KDC OID) in `LocalMachine\My` (optional `NTDS\MY`) und triggert per RootDSE `renewServerCertificate=1` das **sofortige Neuladen von LDAPS Port 636 ohne Neustart**.
- **`agent_exchange`:** Aktiviert das neue Zertifikat via `Enable-ExchangeCertificate -Services SMTP,IIS -Force`.
- **`agent_windows_nps`:** Aktualisiert den Zertifikats-Thumbprint direkt in den Windows NPS 802.1X EAP-TLS/PEAP Richtlinien (`netsh nps`) und startet den `IAS`-Dienst kontrolliert neu.
- **`agent_windows_rds`:** Unterstützt alle Microsoft Terminalserver-/RDS-Rollen (`RDSessionHost` Port 3389 WMI `Win32_TSGeneralSetting`, `RDGateway`, `RDWebAccess`, `RDPublishing`, `RDRedirector`).
- **`agent_windows_iis`:** Bindet HTTPS-SNI-Zertifikate unterbrechungsfrei in IIS um.

## 4. Agent als Container

Ein Linux-Agent kann auch als schlanker Container laufen (distroless, ohne Shell, Benutzer `nonroot`). Nach der Registrierung bietet *Verteilung › Agenten* unter „Als Docker-Container betreiben“ eine `docker-compose.yml` an. Sie enthält Zertifikat, Schlüssel und CA als Compose-Configs. Daneben gehört die Programmdatei `autocert-agent-linux-amd64`:

```bash
chmod +x autocert-agent-linux-amd64 && chmod 600 docker-compose.yml && docker compose up -d
```

Wer lieber ein eigenes Image baut: `docker build -f deploy/docker/Dockerfile --target agent -t autocert/agent .` – die PEM-Dateien werden dann unter `/run/autocert/` eingebunden.

**Geeignet für:**
- **Site-Relay:** Der Container verteilt in einer anderen Netzzone per SSH, WinRM oder API (FortiGate, NetScaler …). Das funktioniert vollständig.
- **Dateiablage:** Das Zielsystem „Linux-Server“ schreibt Zertifikat und Schlüssel in einen eingebundenen Ordner, z. B. das Zertifikatsverzeichnis eines nginx-Containers (`- /srv/nginx/certs:/certs` in der Compose-Datei). Der Ordner muss für den Container-Benutzer beschreibbar sein: `chown 65532 /srv/nginx/certs`.

**Grenzen:**
- Reload-Befehle (`systemctl reload nginx` …) wirken nur im Container, nicht auf dem Host. Den Dienst neu laden muss der Zielcontainer selbst (z. B. nginx mit Dateiüberwachung) oder ein Host-Job.
- Windows-Rollen (IIS, RDS, Exchange …) gehen nicht im Container – dafür den Windows-Dienst oder WinRM nutzen.
- Automatische Agent-Updates sind im Container abgeschaltet: neue Programmdatei bzw. neues Image einspielen und den Container neu starten.
