# Erweiterungsmodule: Zielsysteme und DNS-Provider

Firewalls, Load Balancer, Hypervisoren, Storage, Cloud-Dienste und die meisten DNS-Provider bindet AutoCert über **Module** an. Ein Modul ist eine Datei `module.json`: Formularfelder plus eine feste Folge von HTTPS-Aufrufen – kein Code. So lassen sich Integrationen unabhängig von einem AutoCert-Release korrigieren und ergänzen.

Fest eingebaut bleiben nur Verfahren, die mehr als HTTPS brauchen: SSH (NGINX, Apache, HAProxy), WinRM, die Agent-Installationen für Windows und Linux, der signierte Webhook, RFC 2136, die CNAME-Anleitungen und Windows-DNS über den Agent.

> **Hinweis:** Die offiziellen Module sind mit Mock-Tests geprüft, aber noch nicht an echten Geräten getestet. Teste ein Modul an einem unkritischen Gerät, bevor du es breit einsetzt. Solange ein Modul nicht an einem echten System geprüft ist, bleibt seine Version unter 1.0.0.

## 1. Offizielle Module und Katalog

Die offiziellen Module liegen im Repository [mawi-ch/AutoCert-Modules](https://github.com/mawi-ch/AutoCert-Modules). Jedes Release enthält pro Modul ein signiertes ZIP (`<id>.zip`) und den Katalog `catalog.json`.

- **Mitgeliefert:** AutoCert enthält eine signierte Kopie des Katalogs. Beim Start installiert der Server fehlende offizielle Module (inaktiv). Ist im mitgelieferten Katalog eine neuere Version eines offiziellen Moduls, wird sie als „neue Version wartet“ installiert; die bisherige läuft bis zur Freigabe weiter.
- **Herausgeber-Schlüssel „AutoCert official“:** ist eingebaut und lässt sich nicht löschen. Module mit dieser Signatur gelten als signiert; freigeben musst du sie trotzdem.
- **Katalog:** *Administration › Erweiterungsmodule › Katalog* zeigt alle Module nach Kategorie, mit Suche und den Kennzeichen „installiert“, „Update“ und „braucht den privaten Schlüssel“. „Installieren“ lädt das ZIP, prüft es gegen die Prüfsummen im Katalog und legt es inaktiv ab; danach prüfst und aktivierst du es im Tab „Installiert“.
- **Ohne Internet / Mirror:** Unter *Katalog-Adresse* trägst du eine eigene `https://…/catalog.json` ein; die ZIPs werden im selben Verzeichnis erwartet (`<id>.zip`). Ist der Katalog nicht erreichbar, zeigt AutoCert den mitgelieferten an und installiert daraus.

| Kategorie | Module |
| :--- | :--- |
| Firewalls | Fortinet FortiGate, FortiMail, FortiPAM, Palo Alto PAN-OS, Sophos SFOS, OPNsense, pfSense (REST-API-Paket), Cisco FMC |
| Load Balancer | Citrix NetScaler (ADC), F5 BIG-IP, Progress Kemp LoadMaster |
| Netzwerk | VMware NSX Manager |
| Virtualisierung | Proxmox VE, VMware vCenter |
| Storage & NAS | Synology DSM, TrueNAS, Proxmox Backup Server |
| Cloud | AWS Certificate Manager, Azure Key Vault, Cloudflare (eigenes Zertifikat) |
| DevOps & Secrets | Kubernetes TLS-Secret, HashiCorp Vault (KV v2) |
| DNS Schweiz & DACH | Infomaniak, Exoscale, Hetzner, IONOS, netcup, hosttech, deSEC |
| DNS international | Cloudflare, Amazon Route 53, Azure DNS, DigitalOcean, GoDaddy, Gandi, Porkbun, PowerDNS, Infoblox NIOS (WAPI) |

Feldbeschreibungen und nötige Rechte stehen im README jedes Moduls (Detailansicht › README).

## 2. Umstieg von den eingebauten Integrationen (bis 0.9.x)

Beim ersten Start einer neuen Version stellt AutoCert bestehende Zielsysteme und DNS-Provider automatisch auf das passende Modul um und aktiviert die Module, die verwendet werden. Jede Umstellung steht im Audit-Log (`module.type_migrated`). Die Felder heissen gleich wie bisher, die gespeicherten Zugangsdaten bleiben gültig.

| Bisher | Jetzt |
| :--- | :--- |
| `fortigate`, `fortimail`, `fortipam`, `netscaler`, `paloalto_panos`, `sophos_sfos`, `kemp_loadmaster`, `f5_bigip`, `synology_dsm`, `proxmox_ve`, `proxmox_pbs`, `vmware_vcenter` | `module:autocert.<name>` (z. B. `module:autocert.paloalto-panos`) |
| DNS `cloudflare`, `infomaniak`, `hetzner`, `ionos`, `netcup` | `module:autocert.<name>` |
| DNS `azure` | `module:autocert.azure-dns` – **neue Zugangsdaten nötig:** App-Registrierung mit `tenant_id`, `client_id`, `client_secret` statt eines statischen Tokens |
| DNS `powerdns`, `infoblox` | `module:autocert.powerdns`; `server_url` heisst jetzt `base_url` und muss HTTPS sein (z. B. hinter einem Reverse Proxy). Für Infoblox NIOS gibt es das eigene Modul `autocert.infoblox` (WAPI). |
| DNS `exoscale` | `module:autocert.exoscale` – **Feld „Zone (Domain)“ (`zone_name`) einmal nachtragen**; der eingebaute Treiber schickte den vollen Namen und das falsche Wertfeld |
| `vmware_esxi` | entfällt – nutze vCenter oder SSH |

Gegenüber den eingebauten Versionen sind mehrere Fehler behoben (u. a. F5-Upload, Synology-Anmeldung, Aufräumen bei IONOS und netcup, mehrere TXT-Werte bei Azure DNS und PowerDNS, VIP-Bindung bei FortiGate).

## 3. Ablauf

1. **Installieren:** aus dem Katalog oder über *Manuell installieren* (ZIP hochladen, höchstens 1 MB, oder Repository und Release-Tag mit dem Asset `autocert-module.zip`).
2. **Prüfen:** Ein Klick auf ein Modul im Tab „Installiert“ zeigt Hersteller, Herausgeber, Ziel-Host, Felder, SHA-256 von `module.json`, Herkunft, Signatur, alle Aufrufe (Methode, Pfad, Header-Namen, verwendete Werte) und das README.
3. **Aktivieren:** Signierte Module eines vertrauenswürdigen Herausgebers gibst du mit einem Klick frei; unsignierte nur, wenn du die Modul-ID zur Bestätigung eintippst.
4. **Verwenden:** Aktive Zielsystem-Module erscheinen im Formular für Zielsysteme in ihrer Kategorie (z. B. „Appliances & Server › Firewalls“), DNS-Module bei den DNS-Providern. Sie laufen direkt vom Server, über einen Site-Relay-Agent oder einen lokalen Agent.
5. **Aktualisieren:** Eine neue Version wird inaktiv installiert; bis zur erneuten Freigabe läuft die bisherige weiter. Deaktivieren und Entfernen gehen erst, wenn kein Ziel und kein DNS-Provider das Modul mehr nutzt.

Audit-Log: `module.installed`, `module.activated`, `module.deactivated`, `module.removed`, `module.key_added`, `module.key_removed`, `module.catalog_url_changed`, `module.type_migrated`.

## 4. Sicherheitsmodell

- **Kein Code:** Ein Modul beschreibt nur HTTPS-Aufrufe. Bedingungen, Schleifen und Anmeldeverfahren sind fest vorgegebene Bausteine, keine Programmiersprache.
- **Strenge Prüfung beim Installieren:** unbekannte Felder, nicht deklarierte Platzhalter, unbekannte Filter, Pfade mit Schema, `//` oder `..`, verbotene Header (`Host`, `Content-Length` …) und mehr als 20 Schritte werden abgelehnt.
- **Feste Hosts:** Alle Aufrufe gehen an den Host aus `base_url` (fest im Modul oder als Feld pro Ziel). Einziger zweiter Host ist die Token-Adresse bei `oauth2_client_credentials`; sie ist im Modul fest eingetragen und erscheint auf der Prüfseite und in der Firewall-Matrix. Weiterleitungen nur auf denselben Host, nur HTTPS.
- **Grenzen:** 30 s je Aufruf, 2 min je Aktion, höchstens 1 MB Antwort; `foreach` höchstens 20 Durchläufe; ZIP höchstens 1 MB gepackt, 2 MB entpackt, nur `module.json`, `module.json.sig` und `README.md`.
- **Geheimnisse:** Geheime Felder werden verschlüsselt gespeichert; in Fehlermeldungen werden sie und extrahierte Werte (z. B. Tokens) durch `***` ersetzt.
- **Privater Schlüssel:** `{{cert.key}}` und `{{cert.fullchain_key}}` sind nur erlaubt, wenn das Modul `needs_private_key: true` erklärt – das steht deutlich auf der Prüfseite und im Katalog.
- **TLS:** Zertifikate werden geprüft. Nur wenn das Modul ein Feld `insecure_skip_tls` (Checkbox) erklärt und du es setzt, wird darauf verzichtet.
- **Signatur:** Ed25519 über `autocert-module:` + SHA-256 von `module.json`.

## 5. Format (`module.json`, Schema 1)

```json
{
  "schema": 1,
  "kind": "dns",
  "id": "firma.dns-api",
  "version": "1.0.0",
  "name": "Firma DNS-API",
  "publisher": "Firma AG",
  "vendor": "Firma",
  "category": "ch_dach",
  "description": {"de": "…", "en": "…"},
  "base_url": "https://dns-api.firma.ch",
  "fields": [
    {"key": "zone", "label": {"de": "Zone", "en": "Zone"}, "required": true},
    {"key": "token", "label": {"de": "API-Token", "en": "API token"}, "secret": true, "required": true}
  ],
  "actions": {
    "present": [{"name": "create", "method": "POST", "path": "/zones/{{cred.zone|url}}/records",
                 "headers": {"Authorization": "Bearer {{cred.token|raw}}"},
                 "body": "{\"name\": {{rec.name|json}}, \"type\": \"TXT\", \"value\": {{rec.value|json}}}",
                 "expect_status": [201], "extract": {"id": "json:record.id"}}],
    "cleanup": [{"name": "delete", "method": "DELETE", "path": "/records/{{var.id|url}}",
                 "headers": {"Authorization": "Bearer {{cred.token|raw}}"}}]
  }
}
```

| Element | Bedeutung |
| :--- | :--- |
| `kind` | `dns` (Aktionen `present`, `cleanup`) oder `target` (Aktion `deploy`) |
| `id` | `herausgeber.modul`, Kleinbuchstaben, Ziffern, Bindestrich; Code wird `module:<id>` |
| `vendor`, `category` | Hersteller und Kategorie für Katalog und Formulare. Zielsysteme: `firewall`, `loadbalancer`, `network`, `hypervisor`, `server`, `storage`, `cloud`, `devops`, `webserver`, `other`; DNS: `global`, `ch_dach`, `other` |
| `base_url` | fester HTTPS-Host; sonst muss ein Feld `base_url` existieren |
| `auth` | Anmeldung für alle Schritte (siehe unten); ein Schritt kann sie mit eigenem `auth` ersetzen oder mit `{"type": "none"}` abschalten |
| `fields` | Zugangsdaten (`secret: true` = Passwortfeld, verschlüsselt). Typen: `text`, `textarea`, `number`, `checkbox`; `default` gilt auch zur Laufzeit, wenn das Feld leer ist |
| `config_fields` | nur `target`: nicht geheime Einstellungen (z. B. `base_url`, `insecure_skip_tls`) |
| `needs_private_key` | nur `target`: erlaubt `{{cert.key}}` und `{{cert.fullchain_key}}` |

**Schritte:**

| Element | Bedeutung |
| :--- | :--- |
| `method`, `path`, `headers`, `body` | der Aufruf; Pfad, Header-Werte und Body sind Vorlagen |
| `expect_status` | erlaubte HTTP-Status (Standard: 2xx) |
| `expect_text` | Text, der in der Antwort vorkommen muss (für APIs, die auch bei Fehlern HTTP 200 liefern) |
| `extract` | Werte für spätere Schritte: `json:a.b.0.c`, `json:` (ganzes Dokument), Auswahl `json:items[name={{cfg.cert_name|raw}}].id`, `header:Name` |
| `when` | Bedingung, bis zu drei mit `&&`: `cfg.x`, `cred.x`, `var.x`, `rec.x` (gesetzt; `!` = nicht gesetzt), `ok:<schritt>`, `failed:<schritt>` |
| `continue_on_error` | Fehler dieses Schritts bricht nicht ab; spätere Schritte prüfen ihn mit `failed:<schritt>` (z. B. „aktualisieren, sonst anlegen“) |
| `foreach` | läuft je Zeile eines Felds (`cfg.vips`, `cred.x`), höchstens 20 Zeilen; die Zeile steht in `{{item|…}}` |

**Anmeldeverfahren (`auth.type`):** `basic` (`username`, `password`), `aws_sigv4` (`access_key`, `secret_key`, optional `session_token`, `region`, `service`), `exoscale_v2` (`access_key`, `secret_key`; Exoscale API v2), `oauth2_client_credentials` (`token_url` mit festem Host, Platzhalter nur im Pfad; `client_id`, `client_secret`, optional `scope`). Werte sind Vorlagen über `cred` und `cfg`.

**Platzhalter** `{{bereich.name|filter}}`:

| Bereich | Werte |
| :--- | :--- |
| `cred.<feld>`, `cfg.<feld>` | Felder aus `fields` bzw. `config_fields`; Listenwerte erscheinen zeilenweise |
| `var.<name>` | in einem früheren Schritt extrahiert; `cleanup` sieht die Werte aus `present` desselben TXT |
| `rec.fqdn`, `rec.name`, `rec.value`, `rec.values` | nur DNS: voller Name, Name relativ zum Feld `zone` oder `zone_name` (`@` für die Zone), TXT-Wert, alle TXT-Werte, die gerade unter diesem Namen stehen sollen |
| `cert.pem`, `cert.chain`, `cert.fullchain`, `cert.key`, `cert.fullchain_key`, `cert.name`, `cert.slug`, `cert.cn`, `cert.serial`, `cert.sha256`, `cert.sha1` | nur Zielsysteme |
| `run.timestamp`, `run.timestamp_compact`, `run.date`, `run.unix` | Zeitpunkt des Laufs (z. B. für eindeutige Objektnamen) |
| `item` | aktuelle Zeile bei `foreach` |

- **Ersatzwert:** `{{cfg.cert_name ?? cert.slug|url}}` nimmt den zweiten Wert, wenn der erste leer ist.
- **Wiederholung:** `{{#each rec.values|,}}"{{item|jsonpart}}"{{/each}}` gibt jede Zeile aus, getrennt durch `,`.
- **Filter:** im Pfad `url`, `urlpath`, `form`; in Headern `raw`, `b64`, `url`, `form`, `range`; im Body `json`, `jsonpart` (JSON-escaped ohne Anführungszeichen), `b64`, `url`, `form`, `xml`, `txtlist`, `pem`.
- **Klammern:** `}}` ist für Platzhalter reserviert; schliessende JSON-Klammern im Body schreibst du als `} }`.

## 6. Eigene Module erstellen, testen und veröffentlichen

```bash
autocert-cli module-check modul/                      # dieselben Regeln wie der Server, zeigt alle Schritte
autocert-cli module-test modul/                       # führt module.test.json gegen einen Mock-Server aus
autocert-cli module-keygen herausgeber.key            # einmalig; gibt den öffentlichen Schlüssel aus
autocert-cli module-sign herausgeber.key modul/module.json
autocert-cli module-pack modul/ dist/                 # dist/<id>.zip
autocert-cli module-catalog dist/                     # dist/catalog.json für einen eigenen Katalog
```

`module.test.json` beschreibt Testfälle: Aktion, Feldwerte, Antworten des Mock-Servers und die erwarteten Aufrufe (Methode, Pfad mit Query, Header, Body). Zertifikatswerte und Zeitpunkt sind fest vorgegeben, damit die Erwartungen stabil sind. Beispiele findest du in jedem Modul des offiziellen Repositorys.

Den öffentlichen Schlüssel tragen Betreiber im Tab *Herausgeber-Schlüssel* ein. Für den GitHub-Import hängst du das ZIP als Asset `autocert-module.zip` an ein Release; für einen eigenen Katalog legst du `catalog.json` und die ZIPs in ein Verzeichnis und trägst dessen Adresse als Katalog-Adresse ein.

Allgemeine Beispiele: `docs/examples/module-dns-generic-rest/` (DNS) und `docs/examples/module-target-generic-rest/` (Zielsystem mit Anmeldung, Token und Upload). Beide laufen in der End-to-End-Suite (`make e2e`).
