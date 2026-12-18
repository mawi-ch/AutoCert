# 09 – Architektur & Sicherheitskonzept

Dieses Kapitel zeigt, wie AutoCert intern aufgebaut ist: welche Dienste auf welchen Ports laufen, wie Schlüssel geschützt sind, wie Mandanten getrennt bleiben und wie eine Bestellung vom Auftrag bis zum ausgerollten Zertifikat läuft. Für den Betrieb reichen die Kapitel 1–8; hier steht das Warum dahinter.

## 1. Bausteine im Überblick

AutoCert ist **ein Programm** (`autocert-server`) mit eingebetteter Weboberfläche und eingebetteter SQLite-Datenbank. Dazu kommen die Kommandozeile `autocert-cli` und der `autocert-agent` für Windows und Linux.

```diagram architecture
                  Admin-PC        ACME-Clients     Agenten        alle Clients
                     | :8443         | :8444         | :8446 mTLS   | :8080 HTTP
+-------------------------------- autocert-server ---------------------------------+
|  Admin-UI & API     Interner ACME / EST   Agent-API          CRL / OCSP / CA-Certs |
|  ------------------------------------------------------------------------------  |
|  Kern: Scheduler · PKI · ACME-Client · Ausrollen · Überwachung · Audit · Module   |
|  Tresor (Envelope Encryption)  ·  SQLite  ·  verschlüsselte Backups               |
+----------------------------------------------------------------------------------+
        | 443 ausgehend                  | Push (API, SSH, WinRM)
   [Öffentliche CA, DNS-API]        [Systeme im eigenen Netz]
```

| Baustein | Aufgabe |
| :--- | :--- |
| **Scheduler** | Erneuert fällige Zertifikate, holt fehlgeschlagene Ausrollungen nach, prüft Endpunkte, CAA-Einträge und Agenten, frischt Sperrlisten auf. |
| **PKI** | Root- und Sub-CAs, Zertifikatsprofile, Seriennummern, CRL und OCSP. |
| **ACME-Client** | Bestellt öffentliche Zertifikate per DNS-01 (Kapitel 3). |
| **Interner ACME-/EST-Server** | Stellt internen Clients und Geräten Zertifikate aus (Kapitel 4). |
| **Ausrollen** | Eingebaute Konnektoren (SSH, WinRM, Webhook), Erweiterungsmodule und Aufträge für Agenten (Kapitel 5, 8). |
| **Überwachung** | Prüft Zertifikate live auf den Systemen, meldet Vorfälle und Alarme (Kapitel 6). |
| **Audit** | Jede Änderung landet in einer HMAC-gesicherten Hashkette (Kapitel 6). |

## 2. Getrennte Listener

Jeder Zweck hat einen eigenen Port mit eigenem HTTP-Server. Ein Endpunkt ist nur dort registriert, wo er hingehört – die Admin-API ist auf dem ACME-Port schlicht nicht vorhanden.

| Port | Protokoll | Inhalt | Schutz |
| :--- | :--- | :--- | :--- |
| `8443` | HTTPS | Weboberfläche, Admin- und CLI-API | IP-Allowlist, Anmeldung, MFA, Rate-Limit, Schutz gegen Passwort-Raten |
| `8444` | HTTPS | Interner ACME-Server, Public-ACME-Proxy, EST | IP-Allowlist, EAB oder Netz- und Domain-Bindung, Kontingente |
| `8445` | HTTPS | Windows Auto-Enrollment (optional) | nur aktiv, wenn das Modul eingeschaltet ist |
| `8446` | HTTPS + mTLS | Agent-API | Client-Zertifikat Pflicht, an die Agent-ID gebunden |
| `8080` | HTTP | CRL, OCSP, CA-Zertifikate | nur lesend, zwischengespeichert, Rate-Limit |

Sperrlisten und OCSP laufen bewusst über einfaches HTTP (RFC 5280): Ein Client, der beim TLS-Aufbau die Sperrliste prüft, könnte sie sonst nicht über TLS laden.

## 3. Schlüssel und Geheimnisse

- **Envelope Encryption:** Jeder Mandant hat einen eigenen Datenschlüssel (DEK). Er verschlüsselt private Schlüssel und Zugangsdaten mit AES-256-GCM; den DEK selbst verschlüsselt der Master-Schlüssel (KEK). Der KEK liegt als Datei oder Docker-Secret ausserhalb der Datenbank (`AUTOCERT_MASTER_KEY_FILE`), damit AutoCert nach einem Neustart ohne Eingriff wieder läuft.
- **Root-CA gesperrt:** Der private Schlüssel einer eigenen Root-CA ist zusätzlich mit einer Passphrase geschützt (Argon2id) und im Normalbetrieb gesperrt. Er wird nur zum Ausstellen oder Erneuern einer Sub-CA kurz entsperrt.
- **Nie in Antworten:** Die API gibt verschlüsselte Felder nie heraus. Private Schlüssel lassen sich nur mit eigenem Recht exportieren, und jeder Export steht im Audit-Log.
- **Backups:** immer mit Passwort verschlüsselt (Argon2id + AES-256-GCM), unabhängig davon, ob die Feldverschlüsselung eingeschaltet ist (Kapitel 2).
- **Agent-Updates:** Agent-Programme signiert nur die Release-Pipeline; der private Schlüssel liegt als Secret bei GitHub, nie auf einem AutoCert-Server. Der Agent prüft mit seinem eingebauten öffentlichen Schlüssel und lädt nur vom eigenen Server über mTLS. Wer den Server übernimmt, kann Agenten deshalb höchstens auf ein offizielles neueres Release bringen, aber keinen eigenen Code verteilen (Kapitel 5).

## 4. Mandanten und Rechte

Jeder Zugriff auf Daten trägt einen Bereich (Mandant, Rolle). Das Repository prüft ihn bei jedem Lesen und Schreiben; Daten eines anderen Mandanten sind für Rollen eines Mandanten unsichtbar. Rollen und Rechte sind fest definiert (Superadmin und Auditor global, Mandanten-Admin, Deploy-Operator und Auditor pro Mandant); heikle Aktionen wie der Export privater Schlüssel oder aktive Prüfungen haben ein eigenes Recht.

Anmeldungen laufen lokal (Passwortrichtlinie, TOTP), über Active Directory (LDAPS) oder Microsoft Entra ID (OIDC). Sitzungen sind kurzlebig und werden ungültig, sobald sich sicherheitsrelevante Daten der Person ändern.

## 5. Ablauf: Wildcard-Zertifikat für ein Netz ohne VPN

Das Beispiel verbindet die Kapitel 3 und 5: Ein öffentliches Wildcard-Zertifikat wird über eine CNAME-delegierte Challenge-Zone bestätigt und von einem Site-Relay-Agent auf eine Firewall im Kundennetz ausgerollt.

```diagram order-flow
Vorbereitung (einmalig): _acme-challenge.kunde.ch  CNAME  _acme-challenge.kunde.acme-zone.ch

 1. AutoCert  -> Challenge-Zone : TXT-Eintrag setzen (DNS-API)
 2. AutoCert  -> öffentliche CA : Bestellung für *.kunde.ch, Challenge auslösen
 3. CA        -> DNS            : folgt dem CNAME, liest den TXT-Eintrag
 4. CA        -> AutoCert       : Zertifikat und Kette
 5. AutoCert                    : Schlüssel verschlüsselt speichern, Auftrag für den Agent anlegen
 6. Agent     -> AutoCert :8446 : Auftrag abholen (ausgehend, mTLS)
 7. Agent     -> Firewall       : Zertifikat lokal über die API installieren
 8. Agent     -> AutoCert       : Ergebnis melden; Audit-Eintrag, Status in der Oberfläche
```

Der Agent braucht dafür weder Internetzugang noch eingehende Ports, und die Zugangsdaten der Firewall verlassen AutoCert nur verschlüsselt im Auftrag, der nach der Quittung gelöscht wird.

## 6. Bewusste Entscheidungen

- **Ein Programm, eingebettete Datenbank:** wenig Betriebsaufwand, ein Backup umfasst alles. Der Zustand wird pro Änderung als Ganzes geschrieben – für Tausende Zertifikate ausreichend, nicht für Hochlast-Szenarien gedacht.
- **Herstellerintegrationen als Module:** Firewalls, Load-Balancer und Cloud-APIs sind deklarative, signierte Module statt Go-Code (Kapitel 8). Eingebaut bleibt nur, was mehr als HTTPS braucht (SSH, WinRM, Agent, RFC 2136).
- **Agent statt gespeicherter Admin-Konten:** Für Domain Controller, Exchange und andere Tier-0-Systeme speichert AutoCert keine Zugangsdaten; der lokale Agent erledigt die Arbeit (Kapitel 5).

Die ursprünglichen Planungsentscheidungen sind in [design-decisions.md](./design-decisions.md) protokolliert.
