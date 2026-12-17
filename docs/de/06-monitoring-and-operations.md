# 06 – Monitoring (PRTG / Checkmk / Prometheus), PSA-Tickets & Betrieb

> **Überwachung & Anmeldung:** Dauerhafte Live-Endpunkte, Einmal-Prüfungen (`Einmal prüfen`), Incident-Historie und Alarmkanäle (Teams Adaptive Cards, PSA-Webhook, SMTP/M365) stehen unter **„Überwachung“**, die AD-LDAPS- und Entra-ID-OIDC-Konfiguration unter **„Benutzer & Anmeldung“** bereit.

## 1. Aktive Live-TLS- & STARTTLS-Validierung

AutoCert verlässt sich nicht allein darauf, dass ein API-Upload `HTTP 200` gemeldet hat, sondern prüft aktiv den echten Netzwerk-Port des Zielsystems:
- **HTTPS / SSL-VPN / Webinterfaces** (`443`, `8443`, `10443`)
- **Active Directory LDAPS** (`636`)
- **Mailserver SMTP + STARTTLS & SMTPS** (`25`, `587`, `465`)
- **IMAPS & IMAP + STARTTLS** (`993`, `143`)
- **Microsoft RDP / Terminalserver TLS** (`3389`)

Dabei gleicht AutoCert den **live ausgelieferten SHA-256-Thumbprint** mit dem erwarteten Soll-Zertifikat ab. Hat z. B. ein Webserver sein Reload übersprungen oder liefert eine Firewall noch das alte Zertifikat aus, wird der Status sofort auf `critical` gesetzt.

Ad-hoc-Prüfungen beliebiger Hosts erfordern die Berechtigung `monitoring:probe` (für Auditoren nicht verfügbar) und verweigern Link-Local-, Multicast- und unspezifizierte Ziele (z. B. die Cloud-Metadaten-Adresse `169.254.169.254`).

---

## 2. Einbindung in PRTG, Checkmk, Zabbix & Prometheus

### Paessler PRTG (`REST Custom v2` Sensor)
Richte in PRTG einen Sensor auf `https://<autocert>:8443/api/v1/monitoring/summary` mit Bearer-Token (und optional Header `X-Tenant-ID` für mandantenspezifische Sensoren) ein. Das Feld `$.prtg.result` liefert fertige Kanäle inkl. Schwellenwerten:
- `Valid certificates` (gültige Zertifikate)
- `Expiry warning (<=21d)` (Warnung Ablauf)
- `Expiry critical (<=7d)` (kritischer Ablauf)
- `Shortest remaining lifetime (days)` (kürzeste Restlaufzeit; Warnung `< 14`, Fehler `< 7`)
- `Open incidents` (offene Vorfälle)
- `Unhealthy live endpoints` (fehlerhafte Live-Endpunkte)

Die Kanalnamen sind englisch. Bis Version 0.9.7 waren sie deutsch: bestehende PRTG-Sensoren nach dem Update neu zuordnen.

### Prometheus / Grafana
Endpunkt: `GET /api/v1/metrics`
Exportiert u. a. `autocert_certificates_total{state=...}`, `autocert_min_days_remaining`, `autocert_open_incidents` und `autocert_unhealthy_endpoints`.

---

## 3. Zustandsbasierte PSA-/Ticket-Integration & SIEM/Syslog

- **Keine Ticket-Fluten:** Jeder Fehler erzeugt anhand eines deterministischen `dedup_key` genau **einen** offenen Incident (`incident.created` Webhook mit HMAC-SHA256 Signatur `X-AutoCert-Signature`). Sobald die Erneuerung oder der Rollout erfolgreich nachgeholt wurde, sendet AutoCert automatisch `incident.resolved` mit derselben `correlation_id`, sodass dein PSA-/Ticketsystem das Ticket automatisch schliessen kann.
- **SIEM / FortiAnalyzer:** Setze `AUTOCERT_SYSLOG_ADDR=10.0.0.20:514` und `AUTOCERT_SYSLOG_FORMAT=cef`, um alle Ereignisse im Common Event Format in Echtzeit weiterzuleiten.

---

## 4. Überprüfung der Audit-Hashkette (Compliance / Revision)

Jeder Eintrag im Audit-Log enthält den SHA-256-Hash seines Vorgängers (`prev_hash`). Um die Manipulationsfreiheit jederzeit nachzuweisen:

```bash
autocert-cli --url https://autocert.intern.lan:8443 --token "$TOKEN" audit-verify
```

**Archivieren:** Die Kette wächst mit jedem Eintrag und wird beim Start vollständig geladen. Unter *System → Audit* exportiert ein GlobalSuperAdmin alle Einträge vor einem Datum als JSON-Datei (`GET /api/v1/audit/archive?before=JJJJ-MM-TT`) und entfernt sie danach aus der Datenbank (`POST /api/v1/audit/archive` mit `up_to_seq`, dem `entry_hash` des letzten exportierten Eintrags und dem eigenen Passwort). Der Hash beweist, dass der Export vorliegt; der neuste Eintrag bleibt immer erhalten. Ein mit dem Audit-HMAC-Schlüssel signierter Checkpoint (`audit_checkpoint` im Zustand) markiert den letzten archivierten Eintrag: Werden danach Einträge am Anfang gelöscht oder fehlt der Checkpoint, schlägt die Prüfung fehl. Jede Archivdatei enthält den Checkpoint der vorherigen Datei und lässt sich damit eigenständig prüfen; aufeinanderfolgende Dateien ergeben zusammen die vollständige Kette. Der Vorgang selbst wird als `audit.archived` protokolliert. Offline prüfen (ältestes Archiv zuerst; mit `AUTOCERT_MASTER_KEY_FILE` inklusive MACs):

```bash
autocert-cli audit-archive-verify autocert-audit-1-500.json autocert-audit-501-900.json
```

---

## 5. Zertifikatsdetails, PQC-Bewertung & Zentrales Betriebslog

- **Heute – was dich braucht:** Die Startseite listet nur, was eine Person braucht: fehlgeschlagene Erneuerungen und Ausrollungen, abgelaufene Zertifikate, Zertifikate ohne automatische Erneuerung ab 21 Tagen vor Ablauf (auch kurzlebige), Agenten offline, gestörte Endpunkte und offene Vorfälle – jeweils mit Ursache, Massnahme und einem Knopf an die richtige Stelle. Zertifikate, die AutoCert selbst erneuert, erscheinen dort nicht. Bekannte Verbindungsfehler (Name nicht auflösbar, Verbindung abgelehnt, keine Antwort, Anmeldung abgelehnt, Zertifikat nicht vertraut) werden als Ursache und Massnahme angezeigt, die technische Meldung bleibt aufklappbar.
- **Lebenslinie:** In Liste, Detail und auf „Heute“ zeigt ein Balken die Laufzeit (Ausstellung links, Ablauf rechts), die geplante Erneuerung (blauer Strich) und die zugewiesenen Systeme (grün ausgerollt, gelb ausstehend, rot fehlgeschlagen).
- **Mehrere Zertifikate auf einmal:** In der Zertifikatsliste wählst du mit den Kästchen mehrere Zertifikate aus und rollst sie erneut auf alle zugeordneten Systeme aus (`targets:deploy`) oder setzt für alle denselben Verantwortlichen (`certs:issue`). Die Aufträge laufen nacheinander; die Meldung nennt, wie viele geklappt haben.
- **Zertifikats- & CA-Inspektion:** Die Detailansicht (Seitenpanel) prüft Kette, Gültigkeit, Schlüsselübereinstimmung, Schlüsselaustausch-PQC-Status (`X25519MLKEM768` / ECDSA / RSA), DANE TLSA (`3 1 1`), SPKI-Pin, typisierte SANs, Basic/Name Constraints, eingebettete CT-SCTs und unterstützt Live-Online-OCSP-/CRL-Abfragen (ab `monitoring:probe`).
- **Zentrales Server-Betriebslog (*System › Server-Log*):** Neben der manipulationssicheren Audit-Kette sammelt AutoCert laufende Betriebsereignisse (Scheduler, ACME, CRL/OCSP, Agenten, Deployment, TLS) in einem Ringpuffer mit Filter nach Level/Komponente, Volltextsuche, `.log`-Download und Bereinigungsfunktion. Der Zugriff ist auf globale Rollen (`GlobalSuperAdmin`, `GlobalAuditor`) beschränkt, um die Mandanten-Isolation zu wahren.
