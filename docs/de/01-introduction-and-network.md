# 01 – Einführung: So arbeitet AutoCert in deinem Netzwerk

AutoCert verwaltet Zertifikate an einem zentralen Ort: Es bestellt, stellt aus, verteilt, erneuert, sperrt und überwacht sie. Dieses Kapitel zeigt, wie AutoCert in ein segmentiertes Netzwerk passt, welche Verbindungen nötig sind und wo die Grenzen liegen.

> Kurz gesagt: AutoCert steht in einem internen Server-Segment, braucht keine eingehenden Ports aus dem Internet und erreicht Systeme auf drei Wegen: direkt (Push), über einen Agent oder indem Standard-ACME-Clients ihre Zertifikate selbst abholen.

## 1. Was AutoCert abdeckt

- **Öffentliche Zertifikate** (Let's Encrypt, ZeroSSL, Sectigo …) per ACME **DNS-01**: Die Domain wird über einen DNS-Eintrag bestätigt, ein Webserver im Internet ist nicht nötig (Kapitel 3).
- **Interne PKI** mit Root- und Sub-CA für Server-, Client-, VPN- und Domain-Controller-Zertifikate, dazu Sperrlisten (CRL) und OCSP (Kapitel 4).
- **Verteilung** auf Firewalls, Load-Balancer, Hypervisoren, Webserver und Windows-Rollen – ohne Agent, mit Agent oder über ACME-Clients (Kapitel 5).
- **Überwachung** der ausgelieferten Zertifikate, Alarme und Tickets (Kapitel 6).
- **Mandanten:** Mehrere Firmen oder Bereiche lassen sich in einer Installation strikt getrennt führen.

```diagram lifecycle
Ausstellen / Bestellen -> Ausrollen -> Überwachen -> Erneuern (vor Ablauf, ARI) -> Ausrollen …
                                                   \-> Sperren (CRL/OCSP) bei Bedarf
```

---

## 2. Netzwerkkarte

Die Karte zeigt ein typisches Netz: Jede Zone ist ein eigenes Netzwerk (VLAN/Subnetz), und alle Verbindungen laufen über die Firewall. Die Pfeile zeigen, **wer die Verbindung aufbaut**.

```diagram network
          Internet                Filiale (VPN)        Anderes Netz ohne VPN       Management
   [ACME-CA]  [DNS-API]       [Appliances/Server]      [Agent] -> [Systeme]         [Admin-PC]
          ^ 443 ausgehend          <-> VPN-Tunnel           | :8446 mTLS                | :8443
==================================== Firewall (Perimeter & Segmentierung) ====================================
          |                        | Push 443/22             ^ :8446 mTLS              ^ :8444 ACME
   [AutoCert-Server]          [FortiGate, NetScaler]   [DC, Exchange, IIS + Agent]   [NAS, Linux: ACME-Client]
     Server-Segment            Appliances               Windows-Server               Server/NAS
```

**So liest man die Karte:**
- **Push (AutoCert → System):** AutoCert meldet sich per API, SSH oder WinRM am System an und installiert das Zertifikat. Die Firewall muss Verbindungen vom AutoCert-Server in das Ziel-Segment erlauben.
- **Agent (Agent → AutoCert :8446):** Der Agent fragt regelmässig nach Aufträgen. Die Verbindung geht immer vom Agent aus; im Netz des Agents ist kein eingehender Port nötig.
- **ACME-Client (Client → AutoCert :8444):** Server und Appliances mit eigenem ACME-Client holen und erneuern ihre Zertifikate selbst.
- **Filiale mit VPN:** verhält sich wie ein weiteres Segment. Push und ACME laufen durch den Tunnel.
- **Anderes Netz ohne VPN** (Aussenstelle, Partner- oder Kundennetz, isolierte Zone): Ein Agent im Modus *Site-Relay* übernimmt dort die Verteilung im lokalen LAN.

---

## 3. Verbindungen im Überblick

| Von | Nach | Port | Zweck |
| :--- | :--- | :--- | :--- |
| Admin-Netz | AutoCert | `8443` HTTPS | Weboberfläche und API (IP-Allowlist, MFA) |
| Server, NAS, Appliances | AutoCert | `8444` HTTPS | ACME-Server für interne und öffentliche Zertifikate |
| Agenten | AutoCert | `8446` HTTPS + mTLS | Aufträge abholen, Ergebnisse melden |
| Alle Clients | AutoCert | `8080` HTTP | Sperrlisten (CRL), OCSP, CA-Zertifikate |
| Windows-Clients (optional) | AutoCert | `8445` HTTPS | Windows Auto-Enrollment (nur wenn das Modul aktiv ist) |
| AutoCert | Internet | `443` HTTPS | Öffentliche CA und DNS-API – **nur** für öffentliche Zertifikate |
| AutoCert | Systeme | `443`, `22`, `5986` … | Push per API, SSH oder WinRM (je nach System) |

Eingehend aus dem Internet ist **kein Port** nötig. Ausnahme: Ein Agent in einem Netz ohne VPN muss Port `8446` erreichen (siehe Abschnitt 4). Die genauen Regeln für deine Konfiguration zeigt *System › Netzwerk & Firewall*; dort lassen sie sich auch als CSV exportieren. Die Ports sind unter *System* änderbar (Kapitel 2).

### Zugriff auf AutoCert gezielt einschränken

Wer AutoCert erreichen darf, legst du auf zwei Ebenen fest. Beide ergänzen sich:

- **Extern – Segmentierungsfirewall:** Sie bestimmt, aus welchen Segmenten überhaupt Verbindungen ins Server-Segment kommen, und lässt pro Quelle nur die nötigen Ports durch. Ausgehend erlaubt sie AutoCert nur, was gebraucht wird: `443` zur CA und DNS-API sowie die Ports der Systeme in deren Segmente.
- **Intern – IP-Allowlist in AutoCert:** Unter *System* hat jeder Port eine eigene Liste erlaubter Netze (CIDR, Standard: private Netze und Loopback). Anfragen von anderen Adressen lehnt AutoCert ab – auch wenn die Firewall sie durchlässt. Zusätzlich begrenzt ein Rate-Limit die Anfragen pro Adresse.

| Port | Firewall (welche Segmente) | Allowlist in AutoCert (Beispiel) |
| :--- | :--- | :--- |
| `8443` Admin | nur Management-Netz | Admin-PCs, Jump-Host |
| `8444` ACME | Server- und NAS-Segmente, Filialen | Netze der ACME-Clients |
| `8446` Agent | Segmente und Standorte mit Agent | Agent-Netze, bei Netzen ohne VPN die Adresse des Standorts |
| `8080` CRL/OCSP | alle Clients | alle internen Netze (nur lesend) |

Die Firewall-Matrix unter *System › Netzwerk & Firewall* listet die Regeln für deine Konfiguration und dient als Vorlage für die Firewall.

---

## 4. Der Agent: was er braucht

Der `autocert-agent` läuft als Windows-Dienst, als systemd-Dienst unter Linux oder als Container.

| Frage | Antwort |
| :--- | :--- |
| Braucht der Agent Internetzugang? | **Nein.** Er braucht nur eine ausgehende HTTPS-Verbindung zu AutoCert auf Port `8446`. |
| Braucht er eingehende Ports? | **Nein.** Er baut die Verbindung selbst auf und fragt nach Aufträgen. |
| Wie meldet er sich an? | Mit einem eigenen Client-Zertifikat (mTLS), das AutoCert bei der Registrierung ausstellt und an die Agent-ID bindet. Kein Passwort. |
| Welche Rechte braucht er? | Als lokaler Agent: lokale Administratorrechte auf dem eigenen Server (Dienst als LocalSystem bzw. root), um Zertifikate zu importieren und Dienste neu zu laden. Als Site-Relay: Netzzugriff auf die Systeme im lokalen LAN. |
| Was speichert AutoCert dafür? | Für lokale Agenten keine Zugangsdaten. Für Site-Relay die Zugangsdaten der Systeme – verschlüsselt, und nur im Auftrag an den Agent übergeben. |

**Netz ohne VPN:** Steht der Agent in einem Netz, das AutoCert nur über das Internet erreicht, muss Port `8446` von dort erreichbar sein – am besten nur für die feste öffentliche Adresse dieses Standorts freigegeben. Ohne gültiges Client-Zertifikat lehnt AutoCert jede Verbindung auf diesem Port ab. Der Agent selbst braucht weiterhin keinen allgemeinen Internetzugang, nur diese eine Verbindung.

**Welche Betriebsart wann?**

| Betriebsart | Geeignet für | Firewall |
| :--- | :--- | :--- |
| `direct` (Push ohne Agent) | Appliances und Server im eigenen Netz oder über VPN | AutoCert → System |
| `agent_local` | Domain Controller, Exchange, NPS, RDS, IIS, Linux-Server | Agent → AutoCert `:8446` |
| `site_relay` | Ganze Netze ohne VPN oder ohne Freigabe vom AutoCert-Server | Agent → AutoCert `:8446`, Agent → Systeme im LAN |

Details zu Installation und Konnektoren: Kapitel 5.

---

## 5. Standard-ACME-Clients auf Servern und Appliances

Viele Systeme können Zertifikate selbst per ACME beziehen: certbot, acme.sh, lego, win-acme, Caddy, Traefik, Kubernetes cert-manager und Appliances wie Proxmox VE, OPNsense/pfSense (ACME-Paket) oder Synology DSM. Für sie ist AutoCert einfach eine ACME-CA im eigenen Netz.

**Vorteile:** AutoCert braucht keine Zugangsdaten zum System und keine Freigabe in dessen Segment. Der Client erneuert selbst und lädt seine Dienste selbst neu.

### Interne Zertifikate (eigene Sub-CA)

- **Directory-URL:** `https://<autocert>:8444/acme/<subca-slug>/directory`
- **Zugang:** Unter *Geräte & Clients › ACME & EAB-Token* ein EAB-Token anlegen (Key-ID und HMAC-Schlüssel), beschränkt auf die erlaubten Namen. Mit `allow_preauthorized` gelten diese Namen als bestätigt – praktisch für Systeme, die weder Port 80 öffnen noch DNS-Einträge setzen können.
- **Ohne EAB** (optional): nur aus festgelegten Quell-Netzen und nur für festgelegte Domains; der Client bestätigt dann jeden Namen per `http-01` oder `dns-01`.
- **Vertrauen:** Der Client muss der Root-CA vertrauen, sonst scheitert schon die Verbindung zu `:8444`. Die Root-CA steht unter `http://<autocert>:8080/ca/<root-slug>.pem`.

Beispiel certbot:

```bash
REQUESTS_CA_BUNDLE=/etc/ssl/certs/autocert-root.pem certbot certonly --standalone \
  -d nas.firma.lan \
  --server https://autocert.firma.lan:8444/acme/<subca-slug>/directory \
  --eab-kid <KEY-ID> --eab-hmac-key <HMAC-SCHLÜSSEL> \
  --agree-tos -m it@firma.ch
```

Beispiel win-acme (Windows/IIS):

```powershell
wacs.exe --baseuri https://autocert.firma.lan:8444/acme/<subca-slug>/directory --eab-key-identifier <KEY-ID> --eab-key <HMAC-SCHLÜSSEL>
```

Appliances fragen dieselben Werte in ihrer ACME-Einstellung ab: eigene CA- bzw. Directory-URL, EAB-Key-ID und HMAC-Schlüssel. Die Root-CA vorher als vertrauenswürdig importieren.

### Öffentliche Zertifikate über den Public-ACME-Proxy

- **Directory-URL:** `https://<autocert>:8444/acme/public/<dns-provider-id>/directory`
- Der Client spricht nur mit AutoCert im eigenen Netz. AutoCert bestellt bei der öffentlichen CA und erledigt die DNS-01-Bestätigung mit dem hinterlegten DNS-Provider.
- Der Client braucht dafür **keinen Internetzugang und keine DNS-Zugangsdaten**.

### Welcher Weg passt?

| Situation | Empfehlung |
| :--- | :--- |
| System hat einen ACME-Client | ACME-Client gegen AutoCert |
| Appliance ohne ACME (z. B. FortiGate, NetScaler) | Push (`direct`) oder Site-Relay |
| Domain Controller, Exchange, NPS, RDS | Agent (`agent_local`) |
| Netz ohne VPN und ohne Freigabe vom AutoCert-Server | Site-Relay-Agent, oder ACME-Client mit Freigabe auf `:8444` |

Details zu EAB-Tokens, Domain-Mustern und Zugang ohne EAB sowie Ablauf einer Bestellung, Grenzen des Public-Proxys und häufige Fehler: Kapitel 4, Abschnitt 5.

---

## 6. Vorteile und Grenzen

**Vorteile**
- **Keine eingehenden Ports aus dem Internet:** Öffentliche Zertifikate werden per DNS-01 bestätigt.
- **Ein Ort für alle Zertifikate:** Bestand, Laufzeiten, Verteilung und Sperrung sind an einer Stelle sichtbar; Erneuerung und Verteilung laufen automatisch.
- **Passende Wege für jedes System:** Push für Appliances, Agent für Windows-Rollen, ACME für alles, was es selbst kann.
- **Keine Domain-Admin-Konten im Tool:** Windows-Rollen bedient der lokale Agent.
- **Schlanker Betrieb:** ein Programm mit eingebetteter SQLite-Datenbank, als Container oder nativer Dienst; keine externe Datenbank.
- **Mandantenfähig:** Kunden oder Bereiche bleiben in Daten, CAs und Rechten getrennt.

**Grenzen und Aufwand**
- **Alpha-Software:** Funktionen und Formate können sich noch ändern. Vor dem produktiven Einsatz testen und Backups einrichten.
- **Zentrales Schutzgut:** AutoCert hält CA-Schlüssel und Zugangsdaten. Der Server gehört in ein geschütztes Segment, mit beschränktem Admin-Zugang und Backups.
- **Öffentliche Zertifikate brauchen DNS-Zugriff:** einen DNS-Provider mit API oder eine CNAME-Delegation (Kapitel 3).
- **Push braucht Freigaben:** Für jedes Ziel-Segment muss die Firewall Verbindungen vom AutoCert-Server erlauben. Wo das nicht geht, hilft ein Site-Relay-Agent.
- **Netz ohne VPN:** Port `8446` muss von dort erreichbar sein (mTLS-geschützt, idealerweise auf die Quelladresse beschränkt).
- **Windows-Rollen** gehen nur mit Agent oder WinRM; der Agent im Container kann sie nicht bedienen und aktualisiert sich nicht selbst.

---

## 7. Sicherheitsmerkmale im Überblick

- **Zugriff:** Rollen und Rechte pro Mandant; Export privater Schlüssel nur mit eigenem Recht und protokolliert. Passwortrichtlinie, TOTP-MFA (für Admins erzwingbar), Schutz gegen Passwort-Raten, Anmeldung über Active Directory oder Microsoft Entra ID (Kapitel 2).
- **Netz:** Zugriff doppelt einschränkbar – extern über die Segmentierungsfirewall, intern über eine eigene IP-Allowlist und ein Rate-Limit pro Port (Abschnitt 3); der Agent-Port nimmt nur gültige Client-Zertifikate an.
- **Agenten:** Client-Zertifikat an die Agent-ID gebunden und sperrbar; Aufträge sind verschlüsselt gespeichert, werden nach der Quittierung gelöscht und verfallen nach 24 Stunden.
- **Daten:** Private Schlüssel und Zugangsdaten verschlüsselt gespeichert; Backups mit Passwort verschlüsselt (Argon2id + AES-256-GCM) (Kapitel 2).
- **Nachvollziehbarkeit:** Audit-Protokoll mit HMAC-Hashkette, prüfbar für Revisionen (Kapitel 6).
- **Betrieb:** Container ohne Shell, als unprivilegierter Benutzer, mit schreibgeschütztem Dateisystem; SBOM für alle Komponenten (Kapitel 7).
- **Erweiterungen:** Module sind deklarativ (kein Code), werden streng geprüft und erst nach Freigabe aktiv; optional signiert (Kapitel 8).

## 8. Teststand und Haftungsausschluss

AutoCert ist **Alpha-Software, und viele Funktionen sind nicht getestet** – insbesondere viele Konnektoren, DNS-Provider und Integrationen wurden noch nicht gegen echte Systeme geprüft. Probiere AutoCert zuerst in einer Testumgebung aus und sichere Zertifikate, Schlüssel und Datenbank regelmässig.

AutoCert wird „wie besehen“ (as is) ohne jede Gewährleistung bereitgestellt. Soweit gesetzlich zulässig, lehnt der Autor jede Haftung für Schäden ab, die aus der Nutzung oder im Zusammenhang damit entstehen – etwa durch abgelaufene, falsch ausgestellte oder gesperrte Zertifikate, Betriebsunterbrüche, Datenverlust oder offengelegte Schlüssel. Es gilt die Apache License 2.0 (Datei `LICENSE` im Repository).
