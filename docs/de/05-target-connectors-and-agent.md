# 05 – System-Konnektoren, Windows/Linux-Agent & Site-Relay

> **Wo in der Oberfläche:** Systeme bindest du unter *Systeme* an, Agenten registrierst du unter *Systeme › Agenten* (Programm für Windows und Linux, Installationsskript, mTLS-Client-Zertifikat). Eingebaut sind SSH (NGINX, Apache, HAProxy), WinRM, Webhook und der Agent; Firewalls, Load-Balancer und Cloud-Dienste kommen als Erweiterungsmodule (Kapitel 8).

## 1. Übersicht der Verteilmodelle

Wie die drei Modelle im Netzwerk zusammenspielen (Segmente, Filialen, Firewall-Freigaben) und wann ein Standard-ACME-Client die bessere Wahl ist, zeigt die Netzwerkkarte in Kapitel 1.

```diagram deploy-modes
direct:       AutoCert --(API/SSH/WinRM)--> System
site_relay:   Agent im anderen Netz --(:8446 mTLS, ausgehend)--> AutoCert;  Agent --(API/SSH/WinRM)--> Systeme im LAN
agent_local:  Agent auf dem Server --(:8446 mTLS, ausgehend)--> AutoCert;  Agent installiert lokal
```

1. **`direct` (Agentless Push):** AutoCert installiert das Zertifikat direkt per HTTPS-REST-API oder SSH (ideal für Appliances im selben Netz/VPN).
2. **`site_relay` (anderes Netzwerk – Segment, Filiale, Partner- oder Kundennetz – auch ohne VPN und ohne eingehende Firewall-Ports):** Ein einziger `autocert-agent` in diesem Netz verbindet sich **rein ausgehend** per HTTPS/mTLS zu Port `8446` (Agent-Listener, mTLS-Client-Zertifikat Pflicht) und führt dort lokal im LAN alle Konnektoren und Module (z. B. FortiGate, NetScaler, NGINX/Apache) sowie AD-CRL-Updates aus.
3. **`agent_local` (Tier-0/Tier-1 Schutz):** Der `autocert-agent` läuft lokal als Windows-Dienst auf Domain Controllern, Exchange-, NPS- oder RDS-Servern. **AutoCert speichert keinerlei Domain-Admin-Zugangsdaten!**

**Neues System anbinden:** *Systeme › System anbinden* (oder oben rechts *Neu*) führt in fünf Schritten durch: Systemtyp und Vorlage, Verbindungsweg (direkt, Site-Relay oder Agent auf dem Server – ein neuer Agent lässt sich dabei registrieren, und der Ablauf zeigt, sobald er sich meldet), Einstellungen, Zertifikat und zum Schluss Speichern mit einem Testlauf. Ein Schema zeigt bei jedem Schritt den Weg zwischen AutoCert und dem System.

**System bearbeiten:** Der Stift in der Systemliste öffnet dieselben Schritte mit den gespeicherten Werten (Recht wie beim Anbinden, `certs:export_key`). Der Typ bleibt fest; die Zuweisung des Zertifikats bleibt in der Liste. Zugangsdaten werden nie angezeigt: leere Felder behalten den gespeicherten Wert, ausgefüllte ersetzen ihn. Ändern sich Verbindungsweg, Agent, Einstellungen oder Zugangsdaten, setzt AutoCert den Ausroll-Status zurück, damit der nächste Lauf das Zertifikat sicher neu ausrollt. Der Audit-Eintrag `target.updated` nennt, welche Zugangsdaten ersetzt wurden (nur die Feldnamen).

---

**Agent-Authentisierung & Lebenszyklus:** Beim Anlegen eines Agenten ist die Wahl einer ausstellenden CA Pflicht – AutoCert stellt ein eigenes mTLS-Client-Zertifikat aus. Auf Port `8446` wird jeder Aufruf geprüft: Zertifikatskette gegen die aktiven (nicht widerrufenen) Mandanten-CAs (EKU `clientAuth`), Widerrufsstatus und Bindung des Zertifikats-Fingerabdrucks an die Agent-ID im URL-Pfad. Agenten erneuern ihr mTLS-Zertifikat vor Ablauf (< 30 Tage Restlaufzeit) nahtlos per `POST /agent/v1/{agentID}/renew` (Hot-Reload ohne Neustart, altes Zertifikat wird nach Übergang automatisch als `superseded` widerrufen). Überfällige Agenten (> 10 Min. ohne Heartbeat) werden als offline erkannt und alarmiert. Die Agenten-Liste zeigt pro Agent den letzten Kontakt, das Ablaufdatum des mTLS-Zertifikats (gelb unter 30 Tagen, dann hat die automatische Erneuerung nicht geklappt), offene und fehlgeschlagene Jobs sowie einen Hinweis, wenn der Agent eine andere Version als der Server hat; beim Löschen eines Agenten werden seine mTLS-Zertifikate widerrufen und ausstehende Jobs gelöscht. Site-Relay-Agenten unterstützen ausserdem `--mode` (`all`/`local`/`relay`), `--allowed-relay-cidrs`, `--check` sowie Proxy-Variablen (`HTTP_PROXY`/`HTTPS_PROXY`) und entfernte `tls_probe`-Prüfungen. Job-Nutzlasten (Private Key, Zugangsdaten) liegen verschlüsselt im Ruhezustand, werden erst bei der Auslieferung entschlüsselt und nach der Quittierung gelöscht; nie abgeholte Jobs verfallen nach 24 h.

---

<a id="agent"></a>

## 2. Was der Agent kann

Der Agent fragt alle 20 Sekunden (`--interval`) über eine ausgehende mTLS-Verbindung nach Aufträgen, führt sie aus und meldet das Ergebnis. Er hat keine eigene Logik, wann etwas passiert – das entscheidet AutoCert.

```diagram agent-cycle
1. Registrieren   Systeme › Agenten: AutoCert stellt ein Client-Zertifikat aus (an die Agent-ID gebunden)
2. Abfragen       Agent -> AutoCert :8446 (mTLS, ausgehend): "Gibt es Aufträge?"  + Heartbeat
3. Ausführen      Auftrag entschlüsseln und lokal bzw. im LAN ausführen
4. Melden         Agent -> AutoCert: Ergebnis; AutoCert löscht die Nutzlast, schreibt Audit und Status
```

| Aufgabe | Auftrag | Betriebsart | Mehr dazu |
| :--- | :--- | :--- | :--- |
| Zertifikat auf dem eigenen Server installieren (DC, Exchange, NPS, RDS, IIS, IIS-CCS, Linux-Dateien mit Test und Rollback) | `deploy_cert` | lokal | Abschnitt 4 |
| Zertifikat auf Systeme im LAN ausrollen (SSH, WinRM, Erweiterungsmodule wie FortiGate oder NetScaler) | `deploy_cert` | Relay | Abschnitt 1, Kapitel 8 |
| Sperrliste im Kundennetz veröffentlichen (AD-LDAP-CDP, SMB-Freigabe, SFTP …) | `publish_crl` | Relay | Kapitel 4 |
| DNS-01 über einen Windows-DNS-Server (TXT setzen und entfernen) | `dns_txt` | beide | Kapitel 3 |
| TLS-Endpunkte im lokalen Netz prüfen (Ablauf, Fingerabdruck) | `tls_probe` | Relay | Kapitel 6 |
| IIS-Sites und HTTPS-Bindings auslesen (Auswahl beim Anbinden) | `iis_sites` | lokal | Abschnitt 4 |
| Signiertes Update einspielen (SHA-256 + Ed25519, `--self-test`) | `agent_update` | beide | siehe unten |

**Betriebsart begrenzen:** `--mode all` (Standard) erlaubt alles; `--mode local` lehnt Relay-Aufträge (`site_relay`, Module, Sperrlisten, Prüfungen) ab, `--mode relay` lehnt lokale Installationen ab. `--allowed-relay-cidrs 10.20.0.0/16,10.30.5.0/24` beschränkt zusätzlich, welche Adressen ein Relay-Agent ansprechen darf – auch nach DNS-Auflösung. Ein Proxy geht über `HTTPS_PROXY`.

**Sicherheit:** Jeder Auftrag ist verschlüsselt gespeichert, wird erst bei der Abholung entschlüsselt und nach der Quittung gelöscht; nicht abgeholte Aufträge verfallen nach 24 Stunden. Reload-Befehle auf Linux laufen nur aus einer festen Liste erlaubter Befehle.

**Updates:** AutoCert aktualisiert Agenten auf die eigene Serverversion.

- *Woher:* Die Agent-Programme signiert ausschliesslich die Release-Pipeline auf GitHub (Ed25519, Datei `agent-release.json`). Der Server lädt die Programme seiner eigenen Version von GitHub oder ein Superadmin importiert sie offline (*Verwaltung › System › Sicherheit & Backup › Agent-Updates*). Andere Versionen bietet der Server nie an.
- *Prüfung:* Server und Agent prüfen Prüfsumme und Signatur; der Agent mit dem öffentlichen Schlüssel, der in sein Programm eingebaut ist. Ein übernommener AutoCert-Server kann deshalb keinen fremden Code auf deine Server bringen. Der Agent lädt das Programm nur über seine mTLS-Verbindung vom eigenen Server, lehnt ältere Versionen ab, startet das neue Programm zuerst mit `--self-test` und behält das alte als `.prev`.
- *Wann:* pro Mandant unter *Systeme › Agenten › Agent-Updates*. **Manuell** (Standard): Knopf „Aktualisieren“ pro Agent oder „Alle aktualisieren“. **Automatisch im Wartungsfenster:** Beginn (Serverzeit) und Dauer; der Server aktualisiert einen Agent nach dem anderen und versucht einen fehlgeschlagenen Agent erst im nächsten Fenster wieder. Fehlt das Release, lädt er es im Fenster selbst von GitHub (ausgehend `github.com:443`, siehe Firewall-Matrix).
- *Ablauf:* Nach dem Tausch beendet sich der Agent; der Windows-Dienst bzw. systemd startet ihn mit der neuen Version neu. Das Update gilt erst als erledigt, wenn sich der Agent mit der neuen Version meldet – sonst zeigt die Agentenliste nach 20 Minuten „fehlgeschlagen“ mit Grund.
- *Container* aktualisiert AutoCert nie: neues Image, Container neu starten.
- *Agenten bis 0.9.13* kennen den Release-Schlüssel noch nicht: Installiere sie einmal neu (`install-agent.ps1`/`.sh` erneut ausführen); danach laufen Updates automatisch.

**Fehlersuche:**
- `autocert-agent --check` (mit denselben Parametern wie der Dienst) prüft Zertifikat und Verbindung und beendet sich.
- Protokoll: Windows `C:\ProgramData\AutoCert\agent.log`, Linux `journalctl -u autocert-agent`, Container `docker compose logs`.
- Status **„Keine Verbindung“** (kein Heartbeat seit 10 Minuten): Firewall zu `:8446`, IP-Allowlist des Agent-Ports und Ablauf des Client-Zertifikats prüfen.
- TLS-Fehler „unknown authority“ nach einem Wechsel des Server-Zertifikats: Der Agent braucht ein neues `ca.crt` (Abschnitt 4).
- Auftrag abgelehnt mit „local-only mode“ oder „relay-only mode“: `--mode` passt nicht zur Betriebsart des Systems.

---

<a id="connectors"></a>

## 3. Konfiguration & Minimalberechtigungen der Konnektoren

### Firewalls, Load Balancer, Hypervisoren, Storage und Cloud (Module)
FortiGate, FortiMail, FortiPAM, Citrix NetScaler, Palo Alto PAN-OS, Sophos SFOS, Kemp, F5, Synology, Proxmox VE/PBS, vCenter, OPNsense, pfSense, Cisco FMC, TrueNAS, VMware NSX, Kubernetes, HashiCorp Vault, AWS ACM, Azure Key Vault und Cloudflare sind **Erweiterungsmodule** (Kapitel 8). Sie sind signiert mitgeliefert und erscheinen beim Anbinden eines Systems, sobald ein Superadmin sie unter *Verwaltung › Erweiterungsmodule* aktiviert hat. Felder und die minimal nötigen Rechte beschreibt das README des Moduls. Module laufen direkt, über einen Site-Relay-Agent oder einen lokalen Agent.

- **Minimale Rechte:** Lege für AutoCert ein eigenes API-Konto oder einen eigenen Token an, beschränkt auf Zertifikatsverwaltung und – wo möglich – per Trusted Hosts auf die Adresse von AutoCert bzw. des Site-Relay-Agents.
- **Fehlt ein System?** Im Modulkatalog nachsehen oder selbst ein Modul schreiben (Kapitel 8).

### NGINX & Apache (`ssh_nginx` / `ssh_apache`)
- Überträgt Zertifikat & Schlüssel nativ über `golang.org/x/crypto/ssh` (auch im Distroless-Container ohne externes `ssh`-Binary) atomar mit Dateirecht `0600` (optional mit `host_key_fingerprint`-Pinning), prüft vorab per `sudo nginx -t` bzw. `sudo apachectl configtest` und rollt bei fehlerhafter Konfiguration automatisch auf das vorherige Zertifikat zurück!
- **Konfiguration:** `{"host": "10.0.20.15", "port": 22, "user": "autocert", "fullchain_path": "/etc/nginx/ssl/fullchain.pem", "privkey_path": "/etc/nginx/ssl/privkey.pem"}`

---


### Windows Server ohne Agent (`winrm`)
Installiert das Zertifikat über WinRM (WS-Management über HTTPS, Port 5986) direkt vom AutoCert-Server aus – ohne Software auf dem Windows-Server. Übertragen wird ein PFX mit Einmalpasswort; der private Schlüssel liegt nie als Klartext-Datei auf dem Server, die Temp-Datei wird nach dem Import gelöscht. Danach bindet AutoCert das Zertifikat je nach Auswahl an eine IIS-Website oder an RDP, oder importiert es nur in `LocalMachine\My`.

**Vorbereitung auf dem Windows-Server (einmalig, PowerShell als Administrator):**
```powershell
winrm quickconfig -transport:https    # HTTPS-Listener mit dem Maschinenzertifikat
New-NetFirewallRule -DisplayName "WinRM HTTPS" -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow
```
Ohne Maschinenzertifikat kann ein selbstsigniertes dienen (`New-SelfSignedCertificate -DnsName <fqdn> -CertStoreLocation Cert:\LocalMachine\My`, dann `winrm create winrm/config/Listener?Address=*+Transport=HTTPS '@{Hostname="<fqdn>";CertificateThumbprint="<thumbprint>"}'`). Dann im System den **SHA-256-Fingerabdruck** dieses Zertifikats eintragen (`certutil -store My <thumbprint>` zeigt ihn als „Zertifikathash(sha256)“); AutoCert prüft die Verbindung dann gegen genau dieses Zertifikat.

**In AutoCert:** Systeme › System anbinden › „Windows/Linux“ › „Windows Server per WinRM (ohne Agent)“. Zugangsdaten: ein Konto mit lokalen Administratorrechten auf dem Server (Domänenkonto `FIRMA\benutzer` bzw. `benutzer@firma.ch` oder lokales Konto). Die Anmeldung erfolgt per NTLM innerhalb von HTTPS; Basic-Anmeldung wird nie verwendet. Liegt der Server in einem anderen Netz, führt ein Site-Relay-Agent die Verbindung aus.

**Agent oder WinRM?**
- **Agent:** keine gespeicherten Zugangsdaten, keine eingehenden Ports auf dem Server, unterstützt zusätzlich Exchange, NPS und Domain Controller. Empfohlen für Tier-0-Systeme.
- **WinRM:** keine Installation, aber AutoCert speichert (verschlüsselt) ein Konto mit Administratorrechten und braucht Port 5986 zum Server.

---

### Weitere eingebaute Konnektoren
HAProxy (SSH) und eine signierte Cloud-/Webhook-Schnittstelle stehen als geführte Vorlagen bereit; die benötigten Felder zeigt das WebGUI an.

---

## 4. Windows Tier-0/Tier-1 Installation über `autocert-agent`

Der einfachste Weg führt über die Oberfläche: **Systeme › Agenten › Agent registrieren**. Danach bietet AutoCert drei Downloads an: das Programm, ein Installationsskript (`install-agent.ps1` bzw. `install-agent.sh` mit Zertifikat, Schlüssel und CA-Kette) und den passenden Befehl. Beide Dateien in einen Ordner legen und dort ausführen:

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

Der Agent braucht **keine Zugangsdaten**: Er meldet sich mit seinem Client-Zertifikat (mTLS) an und läuft als LocalSystem. Den Server prüft er mit `ca.crt`; das holt er einmal täglich neu (`GET /agent/v1/<id>/trust`). Ohne eigenes Server-Zertifikat stellt eine Bootstrap-CA (`data/tls/bootstrap-ca.crt`, nur für die Servernamen gültig) das Server-Zertifikat aus, sodass dessen jährliche Erneuerung die Agents nicht trennt. Wechselst du auf ein Server-Zertifikat einer anderen CA, braucht jeder Agent vorher ein neues `ca.crt` (Agent neu einrichten oder Datei ersetzen) – ohne `--ca` nutzt der Agent die System-Zertifikate. Unter Linux richtet `install-agent.sh` einen systemd-Dienst `autocert-agent` ein.

Unterstützte lokale Windows-Module (Speicher-Import ohne Klartext-Keydateien auf Disk):
- **`agent_windows_dc`:** Installiert das Zertifikat (Profil `domain_controller` inkl. Kerberos KDC OID) in `LocalMachine\My` (optional `NTDS\MY`) und triggert per RootDSE `renewServerCertificate=1` das **sofortige Neuladen von LDAPS Port 636 ohne Neustart**.
- **`agent_exchange`:** Aktiviert das neue Zertifikat via `Enable-ExchangeCertificate -Services SMTP,IIS -Force`.
- **`agent_windows_nps`:** Aktualisiert den Zertifikats-Thumbprint direkt in den Windows NPS 802.1X EAP-TLS/PEAP Richtlinien (`netsh nps`, BOM-freies UTF-8, geschütztes Temp-Verzeichnis, `$LASTEXITCODE`-Prüfung) und startet den `IAS`-Dienst kontrolliert neu.
- **`agent_windows_rds`:** Unterstützt alle Microsoft Terminalserver-/RDS-Rollen (`RDSessionHost` Port 3389 WMI `Win32_TSGeneralSetting` inkl. Private-Key-Leserecht für `NETWORK SERVICE`, `RDGateway`, `RDWebAccess`, `RDPublishing`, `RDRedirector`).
- **`agent_windows_iis`:** Bindet HTTPS-SNI-Zertifikate exakt auf Site + Port + Hostheader in IIS um. Optional („Ersetztes Zertifikat entfernen“) löscht es danach das zuvor ausgerollte Zertifikat aus `LocalMachine\My` – nur wenn AutoCert es importiert hat und kein HTTPS-Binding es mehr nutzt.
- **`agent_windows_iis_ccs` (IIS Central Certificate Store):** Legt pro DNS-Name des Zertifikats eine PFX-Datei in den CCS-Ordner (`www.firma.ch.pfx`, Wildcard `_.firma.ch.pfx`). Die Dateien sind mit dem in IIS hinterlegten Kennwort für private Schlüssel geschützt; IIS lädt sie selbst, Bindings bleiben unverändert. Der Ordner kann lokal oder eine Freigabe sein (Schreibrecht für das Computerkonto); mehrere IIS-Server einer Farm teilen ihn. Fällt ein DNS-Name aus dem Zertifikat weg, löscht AutoCert seine alte Datei – aber nur, wenn sie sich mit dem CCS-Kennwort öffnen lässt und genau das zuvor ausgerollte Zertifikat enthält. Fremde Dateien bleiben unberührt.
- **IIS-Sites wählen:** Nach der Wahl des Agents fragt „IIS-Sites vom Agent laden“ den Server nach seinen Sites und HTTPS-Bindings (WebAdministration-Modul). Ein gewähltes Binding füllt Site-Name, Host-Header und Port aus. Der Agent antwortet bei seiner nächsten Abfrage (Standard alle 20 Sekunden), AutoCert wartet höchstens 90 Sekunden.
- **IIS mit mehreren Websites:** Lege pro Site bzw. Binding ein eigenes Ziel an (gleicher Agent, eigener Host-Header). Jedes Ziel hat sein eigenes Zertifikat; jedes Zertifikat wird unabhängig erneuert und nur auf seine Ziele ausgerollt. Ohne Host-Header (kein SNI) teilen sich alle Sites `0.0.0.0:443` und damit ein Zertifikat – AutoCert lehnt deshalb ein zweites Ziel ohne Host-Header auf demselben Port mit einem anderen Zertifikat ab. Ein SAN-Zertifikat für mehrere Sites geht auch: dasselbe Zertifikat mehreren Zielen zuweisen.
- **`agent_windows_nps`-Ergänzung:** Ist kein bisheriger Thumbprint eingetragen, nimmt AutoCert den des zuletzt auf dieses Ziel ausgerollten Zertifikats.
- **`agent_linux`:** Unterstützt zusätzlich `combined_pem_path` (z. B. HAProxy) und `test_command` mit automatischem Rollback der Zertifikatsdateien bei Fehler.
- **Warum On-Prem-Windows-Ziele eingebaut bleiben:** Deklarative Erweiterungsmodule (Kapitel 8) führen ausschliesslich signierte **HTTPS-REST-Aufrufe** ohne Code-/Shell-Ausführung aus. Lokale Microsoft-/Windows-Dienste (IIS, AD/LDAPS, Exchange, NPS, RDS, Windows DNS) sowie WinRM benötigen Windows-CryptoAPI, NTLM/HTTPS-WS-Management oder lokale PowerShell-Cmdlets und bleiben deshalb fest im Server und Agent verdrahtet. Cloud-APIs wie Azure Key Vault und Azure DNS sind bereits als Erweiterungsmodule ausgelagert.

## 5. Agent als Container

Ein Linux-Agent kann auch als schlanker Container laufen (distroless, ohne Shell, Benutzer `nonroot`). Nach der Registrierung bietet *Systeme › Agenten* unter „Als Docker-Container betreiben“ eine `docker-compose.yml` an. Sie enthält Zertifikat, Schlüssel und CA als Compose-Configs. Daneben gehört die Programmdatei `autocert-agent-linux-amd64`:

```bash
chmod +x autocert-agent-linux-amd64 && chmod 600 docker-compose.yml && docker compose up -d
```

Wer lieber ein eigenes Image baut: `docker build -f deploy/docker/Dockerfile --target agent -t autocert/agent .` – die PEM-Dateien werden dann unter `/run/autocert/` eingebunden.

**Geeignet für:**
- **Site-Relay:** Der Container verteilt in einer anderen Netzzone per SSH, WinRM oder API (FortiGate, NetScaler …). Das funktioniert vollständig.
- **Dateiablage:** Das System „Linux-Server“ schreibt Zertifikat und Schlüssel in einen eingebundenen Ordner, z. B. das Zertifikatsverzeichnis eines nginx-Containers (`- /srv/nginx/certs:/certs` in der Compose-Datei). Der Ordner muss für den Container-Benutzer beschreibbar sein: `chown 65532 /srv/nginx/certs`.

**Grenzen:**
- Reload-Befehle (`systemctl reload nginx` …) wirken nur im Container, nicht auf dem Host. Den Dienst neu laden muss der Zielcontainer selbst (z. B. nginx mit Dateiüberwachung) oder ein Host-Job.
- Windows-Rollen (IIS, RDS, Exchange …) gehen nicht im Container – dafür den Windows-Dienst oder WinRM nutzen.
- Automatische Agent-Updates sind im Container abgeschaltet: neue Programmdatei bzw. neues Image einspielen und den Container neu starten.
