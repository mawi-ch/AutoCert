# Erweiterungsmodule: Zielsysteme und DNS-Provider nachrüsten

Zielsysteme und DNS-01-Provider, die AutoCert nicht mitbringt, lassen sich als **Modul** nachrüsten – ohne neues Release und ohne Code. Ein Modul ist eine Datei `module.json`: Formularfelder plus eine feste Folge von HTTPS-Aufrufen an genau einen Host. Installiert wird als ZIP oder direkt aus einem GitHub-Release; aktiv wird ein Modul erst, wenn ein Superadmin es geprüft und freigegeben hat.

## 1. Ablauf

1. **Installieren** unter *Administration › Erweiterungsmodule*: ZIP hochladen (`autocert-module.zip`, höchstens 1 MB) oder Repository und Release-Tag angeben (AutoCert lädt das Asset `autocert-module.zip` von github.com).
2. **Prüfen:** Die Seite zeigt jeden Aufruf (Methode, Pfad, Header-Namen, verwendete Werte), den Ziel-Host, ob der private Schlüssel das System verlässt, den SHA-256 von `module.json`, die Herkunft und die Signatur.
3. **Aktivieren:** Signierte Module eines vertrauenswürdigen Herausgebers werden mit einem Klick freigegeben; unsignierte nur, wenn die Modul-ID zur Bestätigung eingetippt wird.
4. **Verwenden:** Aktive DNS-Module erscheinen bei den DNS-Providern (öffentliche Bestellung, DNS-Test, Erneuerung, Public-Proxy), aktive Zielsystem-Module bei den Zielsystemen unter „Module“.
5. **Aktualisieren:** Eine neue Version wird inaktiv installiert; bis zur erneuten Freigabe läuft die bisherige weiter. Deaktivieren und Entfernen gehen erst, wenn kein Ziel und kein DNS-Provider das Modul mehr nutzt.

Alle Schritte stehen im Audit-Log (`module.installed`, `module.activated`, `module.deactivated`, `module.removed`, `module.key_added`, `module.key_removed`).

## 2. Sicherheitsmodell

- **Kein Code:** Ein Modul kann nur HTTPS-Aufrufe beschreiben. Platzhalter haben die Form `{{bereich.name|filter}}`; es gibt keine Funktionen, Schleifen oder Bedingungen.
- **Strenge Prüfung beim Installieren:** unbekannte Felder im JSON, nicht deklarierte Platzhalter, unbekannte Filter, Pfade mit Schema, `//` oder `..`, verbotene Header (`Host`, `Content-Length` …) und mehr als 20 Schritte werden abgelehnt.
- **Ein Host:** Alle Aufrufe gehen an den Host aus `base_url` (fest im Modul oder als Feld pro Ziel). Weiterleitungen werden nur auf denselben Host verfolgt; nur HTTPS.
- **Grenzen:** 30 s je Aufruf, 2 min je Aktion, höchstens 1 MB Antwort; ZIP höchstens 1 MB gepackt, 2 MB entpackt, nur `module.json`, `module.json.sig` und `README.md`.
- **Geheimnisse:** Geheime Felder werden wie bei den eingebauten Connectoren verschlüsselt gespeichert; in Fehlermeldungen werden sie und extrahierte Werte (z. B. Tokens) durch `***` ersetzt.
- **Privater Schlüssel:** `{{cert.key}}` ist nur erlaubt, wenn das Modul `needs_private_key: true` erklärt – das steht deutlich auf der Prüfseite.
- **TLS:** Zertifikate werden geprüft. Nur wenn das Modul ein Feld `insecure_skip_tls` (Checkbox) erklärt und der Admin es setzt, wird darauf verzichtet.
- **Signatur:** Ed25519 über `autocert-module:` + SHA-256 von `module.json`. Vertrauenswürdige Schlüssel pflegt der Superadmin auf derselben Seite.
- **Einschränkung:** Zielsystem-Module laufen im Direktmodus (Server → Ziel), nicht über Agent oder Site-Relay.

## 3. Format (`module.json`, Schema 1)

```json
{
  "schema": 1,
  "kind": "dns",
  "id": "firma.dns-api",
  "version": "1.0.0",
  "name": "Firma DNS-API",
  "publisher": "Firma AG",
  "description": {"de": "…", "en": "…"},
  "base_url": "https://dns-api.firma.ch",
  "fields": [
    {"key": "zone", "label": {"de": "Zone", "en": "Zone"}, "required": true},
    {"key": "token", "label": {"de": "API-Token", "en": "API token"}, "secret": true, "required": true}
  ],
  "actions": {
    "present": [{"name": "TXT anlegen", "method": "POST", "path": "/zones/{{cred.zone|url}}/records",
                 "headers": {"Authorization": "Bearer {{cred.token|raw}}"},
                 "body": "{\"name\": {{rec.name|json}}, \"type\": \"TXT\", \"value\": {{rec.value|json}}}",
                 "expect_status": [201], "extract": {"id": "json:record.id"}}],
    "cleanup": [{"name": "TXT löschen", "method": "DELETE", "path": "/records/{{var.id|url}}",
                 "headers": {"Authorization": "Bearer {{cred.token|raw}}"}}]
  }
}
```

| Element | Bedeutung |
| :--- | :--- |
| `kind` | `dns` (Aktionen `present`, `cleanup`) oder `target` (Aktion `deploy`) |
| `id` | `herausgeber.modul`, Kleinbuchstaben, Ziffern, Bindestrich; Connector-/Provider-Code wird `module:<id>` |
| `base_url` | fester HTTPS-Host; sonst muss ein Feld `base_url` existieren |
| `fields` | Zugangsdaten (`secret: true` = Passwortfeld, verschlüsselt). Typen: `text`, `textarea`, `number`, `checkbox` |
| `config_fields` | nur `target`: nicht geheime Einstellungen des Ziels (z. B. `base_url`, `insecure_skip_tls`) |
| `needs_private_key` | nur `target`: erlaubt `{{cert.key}}` |
| `expect_status` | erlaubte HTTP-Status (Standard: 2xx) |
| `expect_text` | Text, der in der Antwort vorkommen muss (für APIs, die auch bei Fehlern HTTP 200 liefern) |
| `extract` | Werte aus der Antwort für spätere Schritte: `json:a.b.0.c` oder `header:Name` |

**Platzhalter:**

| Bereich | Werte |
| :--- | :--- |
| `cred.<feld>` | Felder aus `fields` |
| `cfg.<feld>` | Felder aus `config_fields` |
| `var.<name>` | in einem früheren Schritt extrahiert; `cleanup` sieht die Werte aus `present` desselben TXT |
| `rec.fqdn`, `rec.name`, `rec.value`, `rec.values` | nur DNS: voller Name `_acme-challenge.…`, Name relativ zum Feld `zone` (`@` für die Zone selbst), TXT-Wert, alle TXT-Werte, die gerade unter diesem Namen stehen sollen (beim Aufräumen die übrigen) |
| `cert.pem`, `cert.chain`, `cert.fullchain`, `cert.key`, `cert.name`, `cert.cn`, `cert.serial`, `cert.sha256`, `cert.sha1` | nur Zielsysteme |

**Filter** (Pflicht): `json` (als JSON-Zeichenkette, für Bodies), `url` (für Pfade), `b64` (Base64), `raw` (nur in Headern, ohne Zeilenumbrüche), `txtlist` (JSON-Liste von TXT-Inhalten in Anführungszeichen, für `rec.values`), `pem` (unverändert, nur für `cert.pem`, `cert.chain`, `cert.fullchain`, `cert.key`, z. B. in multipart-Bodies). Erlaubt sind im Pfad nur `url`, im Body `json`, `b64`, `url`, `txtlist`, `pem`, in Headern `raw`, `b64`, `url`.

Mehrere TXT-Einträge einer Bestellung (mehrere Namen, Wildcard plus Domain) werden einzeln angelegt und einzeln wieder gelöscht. APIs, die alle TXT-Werte eines Namens gemeinsam ersetzen (RRsets), schreiben in `present` und `cleanup` jeweils `{{rec.values|txtlist}}`; eine leere Liste beim letzten Aufräumen entfernt das RRset.

**Fertige Module** liegen unter `docs/examples/`: deSEC und DigitalOcean (DNS), Palo Alto PAN-OS (Zielsystem, noch nicht an einem echten Gerät getestet) sowie zwei allgemeine REST-Beispiele.

## 4. Erstellen, prüfen, signieren, veröffentlichen

```bash
autocert-cli module-check module.json                        # dieselben Regeln wie der Server
autocert-cli module-keygen herausgeber.key                   # einmalig; gibt den öffentlichen Schlüssel aus
autocert-cli module-sign herausgeber.key module.json         # schreibt module.json.sig
zip autocert-module.zip module.json module.json.sig README.md
```

Den öffentlichen Schlüssel tragen Betreiber unter *Vertrauenswürdige Herausgeber-Schlüssel* ein. Für den GitHub-Import das ZIP als Asset `autocert-module.zip` an ein Release hängen.

Beispiele: `docs/examples/module-dns-generic-rest/` (DNS) und `docs/examples/module-target-generic-rest/` (Zielsystem mit Anmeldung, Token und Upload). Beide laufen in der End-to-End-Suite (`make e2e`).
