# Changelog

Alle relevanten Änderungen an **AutoCert** werden in dieser Datei dokumentiert.
Das Format orientiert sich an [Keep a Changelog](https://keepachangelog.com/de/1.1.0/), und die Versionierung folgt [Semantic Versioning](https://semver.org/lang/de/) (aktuell im **Alpha-Stadium `< 1.0`**).

---

## [Unreleased]

### Geändert
- **Offline-Import der Agent-Programme:** Der Hinweis unter *System › Sicherheit & Backup* verlinkt die GitHub-Release-Seite der Serverversion und nennt die Dateien unter „Assets“.

## [0.9.14-alpha] – 2026-12-18

### Geändert
- **Handbuch neu gegliedert:** Die Kapitel sind durchgehend 1–9 nummeriert. Der veraltete Architektur- und Implementierungsplan ist als Kapitel 9 „Architektur & Sicherheitskonzept“ neu geschrieben; das Design-Interview heisst jetzt `design-decisions.md` und gehört als Hintergrund nicht zum Handbuch.
- **Einheitliches Erscheinungsbild:** Alle Seiten nutzen die volle Breite wie die Listen; Formularfelder stehen dafür in zwei oder drei Spalten (auch Windows AD, Anmeldung & SSO, Mein Konto, Backup, Zertifikat bestellen, Einmal prüfen, Einrichtung). Knöpfe sind überall gleich gross und gleich gestaltet, Speichern steht rechts; Status-Farben (ok, Warnung, Fehler) kommen aus einem gemeinsamen Satz und sind hell wie dunkel gut lesbar; Platzhalter erscheinen nicht mehr in Schreibmaschinenschrift.
- **Geräte & Clients aufgeräumt:** ACME, EAB-Token, EST und Windows AD sind je ein eigener Tab. EAB-Token erscheinen als Liste; ein neuer Token entsteht im Seitenpanel, der HMAC-Schlüssel wird danach einmalig über der Liste gezeigt.
- **Einheitliche Begriffe:** Oberfläche, Server-Meldungen und Handbuch sagen durchgehend „System“ statt „Zielsystem“ bzw. „Ziel“ und „ausrollen“ statt „verteilen“.
- **Mehr Fehler mit Ursache und Massnahme:** Neben DNS, abgelehnter Verbindung, Zeitüberschreitung, Anmeldung und TLS erkennt die Oberfläche jetzt auch einen geänderten Host-Schlüssel, einen nicht erlaubten Zielpfad, einen nicht freigegebenen Befehl, einen fehlgeschlagenen Test/Reload mit Rollback, nicht entschlüsselbare Zugangsdaten und einen vollen Datenträger.
- **Ausroll- und Veröffentlichungsstatus in der Sprache der Oberfläche:** Das Ergebnis des letzten Ausrollens (Systeme) und der letzten CRL-Veröffentlichung (Publisher) wird als Meldungsschlüssel gespeichert und für jede Person in ihrer Sprache angezeigt – auch wenn ein Agent ausgerollt hat. Agenten melden dafür Schlüssel und Werte statt eines fertigen Satzes; der Server übernimmt nur bekannte Ausroll-Meldungen. Bisher gespeicherte Einträge werden nicht umgestellt, ihr Status stimmt erst nach dem nächsten Ausrollen wieder; Agenten müssen aktualisiert werden, sonst erscheint ihr Ergebnis als Rohtext.
- **ACME-Konto löschen deaktiviert es auch bei der CA:** Beim Löschen wird das Konto zuerst bei der CA deaktiviert (RFC 8555 §7.3.6), damit es dort nicht mit der Kontaktadresse aktiv bleibt. Ist die CA nicht erreichbar, wird das Konto trotzdem entfernt; die Meldung sagt das, der Grund steht im Audit-Log.
- **Verständliche Fehler beim Ausrollen:** Fehlende Angaben und Zugangsdaten (SSH-Schlüssel, WinRM-Benutzer, Host, Pfade, Webhook-URL), eine abgelehnte WinRM-Anmeldung und ein falscher Fingerabdruck erscheinen in Vorfällen, Meldungen und Alarmen in der Sprache der Oberfläche statt als englischer Technik-Text. Bekannte Netzwerkfehler in Vorfällen zeigen Ursache und Massnahme, der Rohtext ist aufklappbar.
- **Einrichtung und Firewall-Matrix aufgeräumt:** Die Einrichtung zeigt den Schritt ohne farbigen Kasten, „Speichern“ steht rechts, und „Weiter“ wird erst zur Hauptaktion, wenn der Schritt erledigt ist. Die Firewall-Matrix zeigt statt Zählkacheln eine Regelliste mit Filter und Anzahl je Richtung; die Beschriftungen der Pfeile im Netzwerk-Schema überdecken sich nicht mehr.
- **Menü nach der täglichen Arbeit geordnet:** Heute (bisher Dashboard), Zertifikate, Systeme (bisher Verteilung), Zertifizierungsstellen › Öffentlich / Intern, Geräte & Clients (bisher Client-Zugang), Überwachung; Mandanten, Benutzer, Module und System liegen unter der einklappbaren „Verwaltung“. Oben rechts führt „Neu“ von jeder Seite zu Zertifikat, System oder Agent. Ruhigeres Erscheinungsbild in hell und dunkel: einheitliche Seitenköpfe, Reiter als Leiste, Inhalt auf grossen Monitoren breiter.
- **„Heute“ als Arbeitsliste, Zertifikate mit Lebenslinie:** „Braucht dich“ zeigt statt Zählkacheln nur, was eine Person braucht (fehlgeschlagene Erneuerungen und Ausrollungen, Abläufe ohne Automatik, Agenten offline, gestörte Endpunkte, offene Vorfälle) mit Ursache, Massnahme und direktem Knopf. Eine Lebenslinie zeigt pro Zertifikat Laufzeit, geplante Erneuerung und Ausroll-Status der Systeme. Das Zertifikat-Detail und der Import öffnen als Seitenpanel neben der Liste; Agenten werden ebenfalls im Seitenpanel registriert. Bekannte Verbindungsfehler erscheinen als Ursache und Massnahme, gleiche Einträge in der Zeitleiste werden zusammengefasst. Die Kachel „Läuft bald ab (≤ 21 Tage)“ entfällt – sie zählte mit laufzeitabhängigen Schwellen und zeigte deshalb scheinbar zu wenig.
- **Einheitliches Erscheinungsbild auf allen Seiten:** Auch PKI, Öffentliche Zertifikate, Überwachung, Geräte & Clients, Verwaltung, Konto, Hilfe und Dialoge nutzen jetzt dieselben Farben für Flächen, Linien und Text wie die neuen Ansichten, hell und dunkel. Hauptaktionen haben überall dieselbe Aktionsfarbe statt teils grün, teils blau. Behoben dabei: Tabellenköpfe in PKI-Übersicht und Audit-Log hatten im hellen Modus eine dunkle Linie, und die Anleitung beim Einrichten der Zwei-Faktor-Anmeldung war im hellen Modus kaum lesbar.
- **Firewall-Hinweis nur noch, wenn er zutrifft:** Erneuern, Widerrufen, Importieren und das Aktivieren einer Sub-CA zeigen nicht mehr „Firewall-Matrix prüfen“; dafür erscheint der Hinweis jetzt beim Anlegen eines CRL-Publishers, der eine neue ausgehende Verbindung braucht.
- **Listen zuerst, Anlegen im Seitenpanel – auf allen Seiten:** Überwachung (Endpunkte, Vorfälle), ACME-Konten, DNS-Provider, Mandanten, Benutzer, EST-Profile, CRL-Publisher und die CA-Übersicht zeigen die Liste als Hauptsache; „Neu …“ steht im Listenkopf und öffnet das Formular im Seitenpanel. Das vollständige Formular für interne Zertifikate (CSR, eigene Subject-Felder) öffnet als Seitenpanel unter *Intern › Mit allen Optionen ausstellen*, die CA-Prüfung ebenfalls. Status von Vorfällen und CRL-Publishern erscheint in Worten.
- **Einstellungs- und Werkzeugseiten aufgeräumt:** System (Grundeinstellungen, Sicherheit & Backup, Audit-Archiv), SSO, AD-Registrierung, Konto, Agenten, „Einmal prüfen“, „Zertifikat bestellen“, EAB sowie Root- und Sub-CA anlegen sind in klare Abschnitte mit Titel, einem Satz und der Aktion im Kopf gegliedert statt Karten in Karten. Knöpfe haben überall dieselbe Grösse und stehen rechts statt über die ganze Breite; Schalter wie Feldverschlüsselung oder das Windows-CA-Modul zeigen nur noch die Aktion, die gerade möglich ist. Die Agentenliste steht vor der Erklärung, das Prüfergebnis unter dem Formular. Hinweise (z. B. „Gespeichert“) erscheinen oben rechts und verdecken keine Knöpfe im Seitenpanel mehr. Aufklappbare Abschnitte wie „Wie funktioniert ein AutoCert-Agent?“ haben einen Pfeil, der zeigt, dass sie sich öffnen lassen.

### Hinzugefügt
- **Automatische Agent-Updates:** Der Server verteilt die signierten Agent-Programme seiner eigenen Version – pro Agent oder alle auf Knopfdruck, oder automatisch im Wartungsfenster des Mandanten (ein Agent nach dem anderen). Nur die Release-Pipeline signiert die Programme; der Agent prüft mit seinem eingebauten Schlüssel und lädt nur über mTLS vom eigenen Server, ein übernommener Server kann also keinen fremden Code verteilen. Ein Superadmin lädt das Release unter *System › Sicherheit & Backup* von GitHub oder importiert es offline. Die Agentenliste zeigt, warum ein Agent nicht aktualisiert werden kann (offline, Container …) und ob ein Update fehlgeschlagen ist. Agenten bis 0.9.13 einmal neu installieren; Container weiterhin über das Image. Das Release enthält jetzt auch den Linux-arm64-Agent.
- **Handbuch mit Unterkapiteln und Grafiken:** Unter dem gewählten Kapitel stehen seine Abschnitte zum Anspringen; die Suche bietet passende Abschnitte direkt an. Neue Grafiken zeigen Lebenszyklus, CNAME-Delegation, CA-Hierarchie, ACME-Ablauf, Verbindungswege, Agent-Ablauf und Architektur. „Mehr dazu“ beim Anbinden eines Systems und das Fragezeichen bei *Geräte & Clients* öffnen direkt den passenden Abschnitt. Auf schmalen Bildschirmen wählst du Kapitel und Abschnitt aus einer Liste.
- **Agent und ACME-Clients besser erklärt:** Kapitel 5 zeigt neu, was der Agent alles kann (Aufträge, Betriebsarten, Updates, Fehlersuche); Kapitel 4 zeigt den Ablauf einer ACME-Bestellung, die Grenzen des Public-Proxys und häufige Fehler.
- **Neues Zertifikat Schritt für Schritt:** *Zertifikate › Neues Zertifikat* (auch über *Neu*) führt in vier Schritten von der Quelle (intern, öffentlich, Import) über die Namen und das Ausstellen bzw. Bestellen bis zum Ausrollen auf mehrere Systeme. Die Namen werden schon beim Eintippen gegen die Namensbeschränkungen der Sub-CA bzw. die freigegebenen Domains des DNS-Providers geprüft; fehlende Voraussetzungen (Sub-CA, ACME-Konto, DNS-Provider) nennt der erste Schritt mit direktem Link. Seltene Optionen bleiben im vollständigen Formular.
- **System Schritt für Schritt anbinden:** *Systeme › System anbinden* (auch über *Neu*) führt in fünf Schritten von der Vorlage über Verbindungsweg, Einstellungen und Zertifikat bis zum Speichern mit Testlauf. Ein neuer Agent lässt sich unterwegs registrieren; der Ablauf zeigt die Installationsschritte und meldet, sobald der Agent verbunden ist. Ein Schema zeigt jeweils den Weg zwischen AutoCert und dem System, jeder Schritt hat höchstens einen Hinweis. Die Liste der Zielsysteme zeigt Vorlage, Verbindungsweg und den letzten Ausroll-Status in Worten; reine Client-Zertifikate (Agent-mTLS, 802.1X) werden nicht mehr zum Ausrollen angeboten.
- **System bearbeiten:** Ein angebundenes System lässt sich über den Stift in der Systemliste mit denselben Schritten ändern (`PUT /api/v1/targets/{id}`). Gespeicherte Zugangsdaten werden nie angezeigt; leere Felder behalten sie. Eine geänderte Verbindung setzt den Ausroll-Status zurück.
- **Mehrfachauswahl in der Zertifikatsliste:** Mehrere Zertifikate auf einmal erneut auf ihre Systeme ausrollen oder denselben Verantwortlichen setzen.
- **Schnellsuche legt auch Neues an:** Ctrl+K bietet dieselben Einträge wie *Neu* (Zertifikat intern/öffentlich/Import, System, Agent).

### Behoben
- **Kapitel 2 versprach einen schreibgeschützten Secrets-Ordner:** `host-hardening.sh` bindet `/opt/autocert/secrets` nicht per systemd schreibgeschützt ein, sondern legt ihn nur mit Rechten `0700` an. Die Doku beschreibt das jetzt richtig.
- **Handbuch sprang beim Kapitelwechsel nicht an den Anfang:** Ein neues Kapitel öffnet jetzt oben; Links zwischen Kapiteln funktionieren.
- **Agenten verloren nach dem Neuerstellen des Containers die Verbindung:** Ohne `AUTOCERT_TLS_CERT_FILE` lagen Server-Zertifikat und Bootstrap-CA ausserhalb des Datenverzeichnisses und wurden neu erzeugt. Sie liegen jetzt standardmässig unter `<AUTOCERT_DATA_DIR>/tls`. War der Pfad bei dir nicht gesetzt, entsteht beim nächsten Start einmalig eine neue Bootstrap-CA; die Agents brauchen dann ein neues `ca.crt`.
- **Anzeigefehler beim Bestellen eines öffentlichen Zertifikats:** Ein DNS-Provider ohne freigegebene Domains führte beim Eintippen des Namens zu „can't access property "length", t is null“.
- **Kurzlebige Zertifikate ohne Automatik erschienen spät in „Braucht dich“:** Sie erscheinen jetzt fest ab 21 Tagen vor Ablauf, ab 7 Tagen als Problem.
- **Agentenstatus in Worten:** Die Agentenliste zeigt „Verbunden“, „Wartet auf die erste Verbindung“ oder „Keine Verbindung“ (kein Heartbeat seit 10 Minuten) statt `online`/`pending`; die Meldung beim Ausrollen über einen Agenten nennt ihn beim Namen statt mit seiner ID.

## [0.9.13-alpha] – 2026-12-17

### Hinzugefügt
- **EST: Client-Zertifikate für 802.1X:** Ein EST-Profil stellt wahlweise TLS-Server-, Client- (EAP-TLS) oder kombinierte Zertifikate aus. Bestehende Profile bleiben bei TLS-Server.
- **EST `csrattrs`:** Geräte, die vor der Anfrage die gewünschten Attribute abfragen, erhalten die RFC-konforme Antwort 204 (keine Vorgaben).
- **EST-Erneuerung mit dem Gerätezertifikat:** `simplereenroll` akzeptiert das aktuelle Zertifikat des Geräts als TLS-Client-Authentisierung; ein Passwort ist dann nicht nötig. Port 8444 fragt dafür optional nach einem Client-Zertifikat; ACME-Clients sind nicht betroffen.

### Geändert
- **IIS CCS räumt auf:** PFX-Dateien von DNS-Namen, die ein erneuertes Zertifikat nicht mehr enthält, werden gelöscht – nur wenn sie das zuvor ausgerollte Zertifikat enthalten.

## [0.9.12-alpha] – 2026-12-17

### Behoben
- **Module nach einem Neustart „nicht signiert“:** Das Modul-Manifest wurde beim Speichern neu formatiert, sodass die Signatur nach jedem Neustart nicht mehr passte. Dadurch wurden auch neuere mitgelieferte Versionen und die Sammel-Freigabe übersprungen. Das Manifest wird jetzt unverändert gespeichert; betroffene offizielle Module werden beim Start aus den mitgelieferten Paketen wiederhergestellt. Module, die es dort nicht in derselben Version gibt, bitte neu installieren.
- **Agents verlieren nach der jährlichen Erneuerung des Server-Zertifikats die Verbindung:** Das selbst erzeugte Server-Zertifikat wurde mit neuem Schlüssel neu ausgestellt, und Agents kannten nur das alte. Jetzt stellt eine auf die Servernamen beschränkte Bootstrap-CA es aus; Agents holen ihr `ca.crt` täglich neu und lernen die CA vor der nächsten Erneuerung. Bestehende Installationen erhalten die CA beim Start.

### Hinzugefügt
- **Audit-Archiv prüfen:** `autocert-cli audit-archive-verify <datei>…` prüft exportierte Audit-Archive offline – Hashkette, Anschluss aufeinanderfolgender Dateien und mit `AUTOCERT_MASTER_KEY_FILE` alle MACs.
- **IIS-Site-Erkennung über den Agent:** Beim Anlegen eines IIS-Ziels listet „IIS-Sites vom Agent laden“ die Sites und HTTPS-Bindings des Windows-Servers. Die Auswahl füllt Site-Name, Host-Header und Port aus (Kapitel 5).
- **IIS Central Certificate Store:** Neues Agent-Ziel `agent_windows_iis_ccs` legt pro DNS-Name eine PFX-Datei mit dem CCS-Kennwort in den zentralen Zertifikatspeicher (lokal oder Freigabe). IIS lädt sie selbst (Kapitel 5).
- **EST-Server (RFC 7030):** Geräte wie Switches, Access Points und Drucker holen Zertifikate über `/.well-known/est/<bezeichnung>/` auf `:8444` (`cacerts`, `simpleenroll`, `simplereenroll`). Pro Profil: Sub-CA, Gültigkeit, erlaubte Domains, eigener Benutzer mit erzeugtem Passwort (Kapitel 4).
- **dns-persist-01:** Der Public-ACME-Client nutzt einen dauerhaften `_validation-persist`-Eintrag, wenn die CA es anbietet (Entwurf -01 bis -03, Erkennung am Challenge-Objekt), und nennt sonst im Bestell-Log den einmalig zu setzenden Eintrag. Der interne ACME-Server bietet dns-persist-01 nach Entwurf -03 an (Kapitel 3 und 4).

### Geändert
- **Geplante Backups mit Zertifikats-Zeitleiste:** Die automatischen `.enc`-Backups enthalten jetzt auch die Zeitleisten der Zertifikate (Feld `cert_events`, sichtbar mit `autocert-cli backup-extract`).
- **Schritte gescheiterter Bestellungen und DNS-Tests bleiben erhalten:** Scheitert eine neue Public-ACME-Bestellung oder ein DNS-01-Test, enthält der Audit-Eintrag (`cert.public_acme_failed`, `dns.provider_tested`) jetzt alle Schritte mit Zeitpunkt (`steps`, ersetzt `last_step`). Bisher gingen sie mit einem Neustart verloren.

### Sicherheit
- **Ausgehende Verbindungen über einen Proxy:** Mit `HTTPS_PROXY`/`HTTP_PROXY` prüft AutoCert das Ziel selbst und baut den CONNECT-Tunnel zur geprüften IP auf. Der Proxy löst den Namen nicht mehr ein zweites Mal auf, damit ist kein DNS-Rebinding zwischen beiden Auflösungen mehr möglich. Ziele, die nur der Proxy auflösen kann, gehen weiterhin per Name an ihn.

---

## [0.9.11-alpha] – 2026-12-17

### Sicherheit
- **Go 1.26.12:** Binaries und Images werden mit Go 1.26.12 gebaut; 0.9.10-alpha enthielt drei Lücken in `net/http` aus Go 1.26.11 (GO-2026-7049, GO-2026-7051, GO-2026-7052).
- **ARI-Hinweis-URL:** Die `explanationURL` aus der ARI-Antwort einer öffentlichen CA wird nur noch als absolute http(s)-URL übernommen. Bisher landete jeder Wert ungeprüft als Link in der Zertifikatsansicht (z. B. `javascript:`).
- **Ziele:** Das Anlegen eines Deployment-Ziels erfordert jetzt `certs:export_key`. Ein `DeployOperator` konnte bisher ein Webhook-Ziel auf einen eigenen Server anlegen und so den privaten Schlüssel jedes Zertifikats im Mandanten erhalten.
- **Audit-Log:** Fehler, die nicht angemeldete Clients auslösen können (gesperrte Logins, fehlgeschlagenes Agent-mTLS, Fehler im Entra-Callback), werden pro Quelladresse und Sperrfenster nur noch wenige Male protokolliert; ein gesperrter Login einmal beim Beginn der Sperre. Bisher erzeugte jede solche Anfrage einen Eintrag, und das Audit-Log liess sich unbegrenzt vergrössern.
- **Ausgehendes HTTP hinter einem Proxy:** Mit gesetztem `HTTP(S)_PROXY` sah der SSRF-Schutz nur die Proxy-Adresse. Ziele werden jetzt aufgelöst und geprüft, bevor die Anfrage an den Proxy geht (Webhooks, Module, CRL-Publisher, Alarme, ACME, Agent-Relay).
- **Internes ACME:** Die stündliche Ausstellungsquote eines Kontos lässt sich nicht mehr mit parallelen Finalize-Anfragen überschreiten; Kontoänderungen kollidieren nicht mehr mit parallelen Anfragen desselben Kontos.
- **Passwortbestätigung:** Gesperrte Versuche werden nicht mehr pro Anfrage protokolliert, sondern der Fehlversuch, der die Sperre auslöst.
- **IPv6-Sperren:** Brute-Force-Schutz, Passwortbestätigung und die Audit-Drosselung zählen IPv6-Quellen pro /64-Präfix (wie das Rate-Limit). Ein Client mit eigenem /64 kann die Sperren nicht mehr durch Adresswechsel umgehen.
- **Agent-Installer:** Eine fehlerhafte Ziel-Konfiguration bricht das Deployment ab. Bisher wurde sie ignoriert, und ein IIS-Ziel fiel still auf „Default Web Site“ zurück – es konnte das Binding der falschen Site ändern.
- **IIS ohne SNI:** Ein IIS-Ziel (Agent oder WinRM) ohne Host-Header wird abgelehnt, wenn auf demselben Server und Port schon ein anderes Ziel ohne Host-Header mit einem anderen Zertifikat liegt. Ohne SNI teilen sich alle Sites `0.0.0.0:Port`, und jedes Deployment hätte das Zertifikat der anderen Site überschrieben.

### Geändert
- **Backup enthält die Zertifikats-Zeitleiste:** Der passwortgeschützte Backup-Download enthält jetzt auch die Zeitleisten der Zertifikate, und `autocert-cli backup restore` stellt sie mit den ursprünglichen Zeitpunkten wieder her. Ältere Backups ohne Zeitleiste lassen sich weiterhin einspielen. Scheitert eine neue Public-ACME-Bestellung, hält der Audit-Eintrag zusätzlich den letzten erreichten Schritt fest (`last_step`).
- **Audit-Speicherung:** Die Audit-Hashkette liegt in einer eigenen SQLite-Tabelle `autocert_audit` (eine Zeile pro Eintrag); jede Speicherung hängt nur neue Einträge an, statt die ganze Kette neu zu schreiben. Bestehende Daten werden beim Start einmalig übernommen.
- **Deployments werden nachgeholt:** Jedes Ziel merkt sich, welches Zertifikat zuletzt erfolgreich installiert wurde (`deployed_cert_id`, `deployed_thumbprint`). Weicht es vom zugewiesenen ab – fehlgeschlagenes Deployment nach einer Erneuerung oder neue Zuweisung –, rollt der Scheduler es mit Backoff (15 min → 1 h → 4 h → 12 h) erneut aus. Ziele, die noch nie ausgerollt wurden, bleiben unberührt. Agent-Jobs, die ablaufen oder nicht zustellbar sind, markieren ihr Ziel jetzt als fehlgeschlagen, statt es für immer auf „queued_for_agent“ stehen zu lassen.
- **Parallele Erneuerung:** Fällige Zertifikate werden mit bis zu vier parallelen Abläufen erneuert; eine langsame Bestellung (DNS-Propagation, Deployment) hält die anderen nicht mehr auf. Bestellungen über denselben DNS-Provider laufen weiterhin nacheinander, damit sich ihre TXT-Records nicht gegenseitig löschen.
- **IIS: ersetztes Zertifikat entfernen (optional):** Neue Option an IIS-Zielen (Agent und WinRM). Nach dem Umbinden wird das zuvor ausgerollte Zertifikat samt Schlüssel aus `LocalMachine\My` gelöscht, wenn AutoCert es importiert hat und kein HTTPS-Binding es mehr nutzt. NPS-Ziele übernehmen den bisherigen Thumbprint automatisch, wenn keiner eingetragen ist.

### Hinzugefügt
- **Audit-Log archivieren:** Unter *System → Audit* exportiert ein GlobalSuperAdmin alte Audit-Einträge als JSON-Datei und entfernt sie danach mit seinem Passwort aus der Datenbank. Ein signierter Checkpoint hält die verkürzte Kette prüfbar; wer ohne Schlüssel Einträge am Anfang löscht, fällt bei der Prüfung auf (Kapitel 6).
- **Zertifikats-Verlauf:** Jedes Zertifikat hat einen dauerhaften Verlauf über alle seine Erneuerungen (*Zertifikate › Details › Ziele & Lifecycle*): ACME-Bestellschritte – jetzt auch bei automatischen Erneuerungen –, Erneuerungen und Fehlschläge, Änderungen des ARI-Fensters, Deployments pro Ziel und Widerrufe. Gespeichert in der neuen SQLite-Tabelle `autocert_cert_events` (höchstens 500 Einträge pro Zertifikatskette), abrufbar über `GET /api/v1/certificates/{id}/events`. Nicht Teil von Backups.
- **Nächste Erneuerung:** Die Detailansicht zeigt, wann der Scheduler das Zertifikat erneuert (Schwellwert oder Zeitpunkt im ARI-Fenster), Fehlversuche mit nächstem Versuch und pro Ziel, ob das aktuelle Zertifikat ausgerollt ist. Die API liefert dazu `next_renewal_at` am Zertifikat sowie `deployed_cert_id` und `deploy_fail_count` am Ziel.
- **ARI im internen ACME-Server (RFC 9773):** Das Directory einer Sub-CA nennt `renewalInfo`. ACME-Clients wie Caddy/certmagic, win-acme, certbot oder acme.sh fragen damit selbst nach dem Erneuerungsfenster (2/3 bis 5/6 der Laufzeit, bei widerrufenen Zertifikaten sofort) und verweisen mit `replaces` auf das alte Zertifikat; AutoCert verknüpft beide, sodass das alte nicht mehr als ablaufend gemeldet wird. Nicht beim Public-ACME-Proxy.
- **Bevorzugte Kette:** Ein öffentliches ACME-Konto kann eine bevorzugte Zertifikatskette angeben (Common Name des Ausstellers des obersten Zertifikats, wie `--preferred-chain` bei certbot). Bietet die CA passende alternative Ketten an (RFC 8555 §7.4.2, `Link: rel="alternate"`), wird diese gespeichert; sonst die Standardkette.
- **Ausweich-CA (Issuer-Fallback):** Ein öffentliches Zertifikat kann ein zweites ACME-Konto haben (*Details › Ziele & Lifecycle*, `fallback_acme_account_id`). Nach drei fehlgeschlagenen Erneuerungen in Folge bestellt der Scheduler dort; danach tauschen die beiden Konten die Rollen. Der Wechsel steht im Verlauf.
- **Agenten-Status:** Die Agenten-Liste zeigt das Ablaufdatum des mTLS-Zertifikats, offene und fehlgeschlagene Jobs, einen Hinweis bei abweichender Version und den letzten Kontakt in der Zeitzone und Sprache der Oberfläche. `GET /api/v1/agents` liefert dazu `mtls_not_after`, `jobs` und `outdated`.
- **tls-alpn-01 im internen ACME-Server (RFC 8737):** Neben `http-01` und `dns-01` wird `tls-alpn-01` angeboten (nicht für Wildcards). Damit kann z. B. eine FortiGate interne Zertifikate direkt bei einer Sub-CA beziehen.

### Behoben
- **Agenten:** Neue Agenten werden mit Erstellungsdatum gespeichert (`created_at` war `0001-01-01`). Die Agenten-Liste zeigt bei Agenten, die sich noch nie gemeldet haben, keinen letzten Kontakt mehr.

---

## [0.9.10-alpha] – 2026-12-11

### Hinzugefügt
- **Erweiterungsmodule:** Sammelaktionen zum Herunterladen aller Katalog-Updates (`POST /api/v1/modules/catalog/update-all`) sowie zum gemeinsamen Freigeben signierter ausstehender Updates (`POST /api/v1/modules/activate-pending`).
- **Interne PKI & Sperrarchitektur:** Sub-CA-Widerruf (`POST /api/v1/pki/cas/{id}/revoke`), manuelle Root-CRL-Erneuerung (`POST /api/v1/pki/cas/{id}/refresh-root-crl`) inkl. Scheduler-Ablaufwarnung, Sub-CA-Zweck-/EKU-Beschränkungen (`tls_server`, `tls_client_ad`, `code_signing`), erweiterte Name Constraints (Excluded DNS, IP-CIDRs, E-Mail) inkl. Pre-Issuance-Prüfung, `Ed25519`-Parität für Root- & Sub-CA, direkte PKCS#10-CSR-Signierung im GUI (`POST /api/v1/certificates/internal/csr`), CRL-`IssuingDistributionPoint` (RFC 5280 §5.2.5) sowie optionaler delegierter OCSP-Responder (`id-kp-OCSPSigning` + `id-pkix-ocsp-nocheck`, `POST /api/v1/pki/cas/{id}/ocsp-responder` inkl. automatischer Scheduler-Rotation).
- **Interner ACME-Server (RFC 8555) & Proxy:** Unterstützung für `revokeCert` (§7.6, per Konto-`kid` oder Zertifikats-`jwk`) und `keyChange` (§7.3.5) sowie optionales `acme_account_id`-Override pro Proxy-EAB-Token (z. B. Staging vs. Prod über denselben DNS-Provider).
- **Zentrales Server-Betriebslog:** Neuer Ringpuffer (`internal/applog`), `GET /api/v1/system/logs`, `POST /api/v1/system/logs/clear` sowie UI-Tab *System › Server-Log* (für `GlobalSuperAdmin`/`GlobalAuditor`).
- **Öffentlicher ACME-Widerruf:** Echter Widerruf öffentlicher ACME-Zertifikate bei der CA nach RFC 8555 §7.6 (`revokeCert`, Fail-Closed).
- **Public ACME 2026+ (47d/6d-Ready):** ACME Renewal Information (ARI, RFC 9773 `renewalInfo` + `replaces` inkl. Jitter-Fenster & ARI-Hinweis in der Detailansicht), ACME-Profiles-Unterstützung (`meta.profiles` im Directory & Bestellformular), optionale `allowed_domains`-Einschränkung pro DNS-Provider sowie proportionale Monitoring-/Ablauf-Schwellen (`min(21d, Laufzeit/3)` / `min(7d, Laufzeit/6)`).
- **Überarbeitetes Zertifikatsdetail- & CA-Inspect-Modal:** 5 strukturierte Tabs (Übersicht & Prüfungen, X.509 & Extensions, Zertifikatskette, Ziele & Lifecycle, Export & PEM) inkl. SPKI-Pin, DANE TLSA (`3 1 1`), SHA-1, SKI/AKI, typisierten SAN-Chips (`DNS`, `IP`, `E-Mail`, `URI`, `UPN / AD-SID`), Basic/Name Constraints, PKINIT-KDC-EKU, eingebetteten CT-SCTs, Live-Online-OCSP-Check, `.cer`/`.chain.pem`/`.p7b`-Exports, PQC-Readiness-/Hybrid-PQC-Badge, konfigurierbarem `renew_before_days`, Suche/Inaktiv-Filter in der Vault-Tabelle und CA-Inspektionsmodal.

### Behoben & Gehärtet
- **TLS & PQC (Go 1.26):** Restriktives `CurvePreferences`-Override entfernt, damit `X25519MLKEM768` auf allen HTTPS-Listenern aktiv bleibt; `hardenedTLS.Clone()` pro Server; Agent-mTLS erzwingt TLS 1.3; Bootstrap-Serverzertifikat mit 159-Bit-Serial, korrektem IP-SAN, 365-Tage-Laufzeit, atomarem Schreiben und Zero-Downtime-Hot-Reload (`GetCertificate`).
- **Public ACME, DNS-01 & CAA:** Exponentielles Renewal-Backoff (`15m → 1h → 4h → 12h`) inkl. `Retry-After` bei `429`; strikte Base64-EAB-HMAC-Prüfung mit Scrubbing nach Account-Registrierung; `rfc2136` erzwingt TSIG standardmässig (`fudge <= 300s`); Webhook-DNS-Solver erzwingt `https://` + Zeitstempel-Signaturheader; `checkAlias` und tägliche CAA-Prüfung nutzen Pro-SAN Split-DNS-Resolver, `caaIssuers` sowie RFC-8657-`accounturi` & DNSSEC-`SERVFAIL`.
- **Betriebs-, Agent- & Container-Härtung:** `--check` nutzt neu mTLS-geschütztes `GET /agent/v1/{agentID}/ping` statt `/healthz`; Agent-mTLS-Erneuerung nutzt lokale CSR-Signierung (Private Key verlässt den Host nicht) inkl. `RootCAs`-Reload & `NoRedirects`; M365-Graph-Mail nutzt `netguard`; `cidrCache` für Listener-ACLs; `X-Content-Type-Options: nosniff` auf `:8444–:8446`/`:8080`; optionales HSTS `includeSubDomains`; Distroless `--healthcheck`, gepinnte Docker-Digests, `TARGETARCH`-Support, `mem_limit`/`pids_limit`, UFW-Härtung für `:8446`/`:8080` und schreibgeschütztes `/opt/autocert/secrets` in systemd.
- **Kryptografie & Vault:** `EnvelopeVault` blockiert `v=0`-Klartext-Downgrades bei aktiver DB-Verschlüsselung, leitet Subkeys per `crypto/hkdf` ab (mit Legacy-Fallback für Bestandsdaten), bindet KDF-Parameter im Backup-Format v4 in die GCM-AAD ein (v3 weiter lesbar) und unterstützt Offline-Master-KEK-Rotation via `autocert-cli rotate-kek`; PFX-Exports verlangen min. 12 Zeichen und nutzen 100'000 PBKDF2-Iterationen; `winps` nutzt standardmässig FIPS-kompatibles `pkcs12.Modern` (mit optionalem Legacy-PFX-Schalter).
- **AD Auto-Enrollment & interner ACME-Server:** Gemeinsamer GPO-Provisioner von `ad_user` ausgeschlossen (ESC1-Schutz), LDAPS-SID-Suche Fail-Closed und eindeutig (`entryCount == 1`), GPO-Skript publiziert nur noch selbstsignierte Roots in `RootCA`; EAB-Tokens binden sich an den Account-Thumbprint und unterstützen `allow_wildcards`, Laufzeit & Stunden-Quota; HTTP-01-Redirects bleiben auf Policy-Domains begrenzt; SHA-1-CSRs und RSA > 8192 Bit werden abgelehnt.
- **Monitoring, CRL & OCSP:** TLS-Probes prüfen echte Zertifikatskette (`ChainValid`) und Hostname; ersetzte (`renewed`) Zertifikate verzerren keine Ablauf-Metriken mehr; O(1)-Serial-Index für OCSP, CRL-Pruning (>30 Tage abgelaufen), Bedarfserkennung statt ständiger 15-Min.-Neusignatur und OCSP-Unknown-Serial-Rate-Limit.
- **Erweiterungsmodule & UI:** Dialog „Manuell installieren“ wird durch `m-auto` wieder zentriert im Viewport statt oben links dargestellt; aktive Sub-CA-Filterung, Copy/Download für ausstehende Sub-CA-CSRs, farbige CA-Status-Badges sowie Null-Safety im CA-Inspect-Modal für selbstsignierte Root-CAs (`"chain": []`).

---

## [0.9.9-alpha] – 2026-12-10

### Hinzugefügt
- **Agent-Lebenszyklus, Site-Relay & Monitoring:** Automatische mTLS-Zertifikatserneuerung (`POST /agent/v1/{agentID}/renew` + Hot-Reload ohne Neustart), Agent-Offline-Erkennung inkl. Incident/Recovery und Prometheus-Metriken (`autocert_agents_*`), Site-Relay-Unterstützung für `tls_probe` und CRL-Publisher (`relay_agent_id` in der UI inkl. `queued_for_agent`-Status-Tracking), `--mode`/`--allowed-relay-cidrs`/`--check`, Proxy-Support, Windows-Logrotation sowie `linux/arm64`-Agent-Build.
- **Erweiterte DNS-01- & Zielsystem-Optionen:** `agent_linux` unterstützt `combined_pem_path` und `test_command`-Rollback; `agent_windows_rds` legt `roles` im UI frei; SSH-Vorlagen zeigen `host_key_fingerprint`; EAB-Snippets enthalten `acme.sh` und Wildcard-Unterscheidung; DNS-Provider-Vorlagen unterstützen `type`, `default` und `hint`.
- **Modul-Engine & Seed-Katalog:** AWS SigV4 signiert sämtliche `x-amz-*`-Header (z. B. `X-Amz-Target` für AWS ACM); gebündelte Seed-Module auf `AutoCert-Modules v0.2.0` aktualisiert.

### Behoben
- **RFC-Konformität & Interoperabilität:** Base64URL-Thumbprints bei JWS/EAB (RFC 7638/8555), PKIX-Subject/KeyUsage/SAN-Korrekturen bei AD- und Sub-CA-Profilen, `responderID` per `KeyHash` und konsistentes `thisUpdate`/`nextUpdate` bei OCSP/CRL, `Retry-After` bei Rate-Limits/Brute-Force sowie korrektes `Content-Type`/`Cache-Control` auf ACME-Antworten.
- **Umfassende Sicherheits-Härtung:** Strikte AD-Identity-Bindung im WinCA-Modul (ESC1-Schutz), erweiterter `netguard`-SSRF-Schutz (IMDSv6, NAT64, `0.0.0.0/8`, CGNAT), Audit-HMAC-Prüfung mit Tamper-Erhalt und CEF-Escaping, gehärtete HAProxy/SSH/WinRM-Befehle, Argon2id-Concurrency-Grenzen, Webhook-Versiegelung, getrennter DEK für globale Secrets, OIDC-Claim-Prüfung, HTTP-Header (`WWW-Authenticate`, `Cache-Control: no-store`, strengere CSP) und React-ErrorBoundary.
- **DNS, Geräte- & GPO-Skripte:** RFC-2136-Updates akzeptieren Base64/Hex-TSIG-Secrets, nutzen Zufalls-TxID, prüfen TSIG-Antworten und nutzen TCP-Fallback; `dnscheck` meldet `SERVFAIL` als Fehler, folgt CNAMEs und nutzt den konfigurierten Resolver; `winps` schliesst X509-Stores via `try/finally`, vergibt `NETWORK SERVICE`-Key-ACLs bei RDS/RDP und prüft exakte IIS-Bindings; PowerShell-GPO- und NPS-Skripte prüfen `$LASTEXITCODE`, nutzen BOM-freies UTF-8 und räumen temporäre Dateien sauber auf.

---

## [0.9.8-alpha] – 2026-12-10

### Geändert
- **Handbuch-Einführung (Kapitel 1):** neues Kapitel „So arbeitet AutoCert in deinem Netzwerk“ mit Netzwerkkarte (Segmente, Filiale mit und ohne VPN, Firewall), Übersicht aller Verbindungen, Zugriffsschutz in zwei Ebenen (Segmentierungsfirewall und IP-Allowlist pro Port), Anforderungen des Agents (kein Internetzugang, keine eingehenden Ports), Einbindung von Standard-ACME-Clients (certbot, win-acme, Appliances; interner ACME und Public-ACME-Proxy), Vor- und Nachteilen sowie den Sicherheitsmerkmalen. Die übrigen Kapitel rücken eine Nummer nach; die Nummern entsprechen jetzt den Dateinamen.
- **Begriffe:** Statt „Kundennetz“ ist durchgehend von einem anderen Netz (Segment, Filiale, Partner- oder Kundennetz, auch ohne VPN) die Rede – in Handbuch, Oberfläche und Firewall-Matrix.
- **Handbuch in Du-Form:** Die restlichen Kapitel sprechen wie die Oberfläche mit „du“ statt „Sie“.
- **Lizenz und Haftungsausschluss:** AutoCert steht unter der Apache License 2.0 (`LICENSE`, `NOTICE`). README, Handbuch (Kapitel 1) und Anmeldeseite weisen darauf hin, dass viele Funktionen nicht getestet sind und jede Haftung ausgeschlossen ist, soweit gesetzlich zulässig.
- **Weitere Sprachen vorbereitet:** Sprachumschalter, Server-Kataloge, Vorlagen-Übersetzungen und Handbuch sind nicht mehr fest auf Deutsch/Englisch verdrahtet; Datumsangaben folgen der gewählten Sprache. Wie eine Sprache dazukommt, steht in CONTRIBUTING.md.
- **Server-Meldungen übersetzt:** Firewall-Matrix, DNS-Delegationsprüfung, Erfolgsmeldungen beim Verteilen, Alarme (Titel und Details) sowie Fehler beim Modul-Import erscheinen jetzt in der Sprache der Oberfläche. Alarme an Teams, PSA und E-Mail gehen weiterhin in der Standardsprache (Deutsch) hinaus.
- **Code-Kommentare auf Englisch:** Alle Kommentare in Go, TypeScript, Skripten und Konfigurationsdateien sind jetzt englisch; das ist der Projektstandard (AGENTS.md, CONTRIBUTING.md). Log- und Audit-Meldungen sind ebenfalls englisch.
- **Technische Texte auf Englisch:** Fehlermeldungen an ACME-Clients, Kommandozeile (Hilfe und Ausgaben), erzeugte Installations- und GPO-Skripte, Windows-Dienstbeschreibungen, Logs, neue Audit-Begründungen, technische Fehlerdetails sowie die Kanäle für PRTG und die Prometheus-Beschreibungen sind jetzt englisch. **Achtung PRTG:** Die Kanalnamen haben sich geändert (z. B. `Valid certificates` statt `Gueltige Zertifikate`) – bestehende Sensoren neu zuordnen. Neue Installationen legen den Mandanten „Default tenant“ an.
- **Herstellerintegrationen als Erweiterungsmodule:** Zielsysteme (FortiGate, FortiMail, FortiPAM, NetScaler, Palo Alto, Sophos, Kemp, F5, Synology, Proxmox VE/PBS, vCenter, Azure Key Vault) und DNS-Provider (Cloudflare, Infomaniak, Hetzner, IONOS, Azure DNS, PowerDNS, netcup, Exoscale, deSEC, DigitalOcean) sind nicht mehr fest eingebaut, sondern signierte Module aus dem offiziellen Repo `mawi-ch/AutoCert-Modules`. Sie lassen sich getrennt von AutoCert aktualisieren. Der Schlüssel „AutoCert official“ ist vorinstalliert; eine signierte Erstversion aller Module steckt im Server (offline nutzbar). Beim Start stellt AutoCert bestehende Zielsysteme und DNS-Provider automatisch auf die Module um (versiegelte Zugangsdaten bleiben erhalten, Audit-Eintrag `module.type_migrated`) und aktiviert benutzte Module. Eingebaut bleiben SSH (NGINX/Apache, HAProxy), WinRM, Agent, Webhook und RFC 2136.
- **Neue Module (ungetestet):** Zielsysteme OPNsense, pfSense, Cisco FMC, TrueNAS, VMware NSX, Kubernetes-Secret, HashiCorp Vault, AWS ACM, Cloudflare (eigenes Zertifikat); DNS Route 53, GoDaddy, Gandi, Porkbun, hosttech, Infoblox WAPI.
- **Modul-Engine erweitert:** Bedingungen (`when`), Schleifen (`foreach`), Anmeldung per Basic, AWS SigV4, Exoscale v2 und OAuth2 Client Credentials, neue Filter und Auswahl in `extract`; Module laufen auch über Site-Relay und den Agent. Neue CLI-Befehle `module-test`, `module-pack` und `module-catalog`.
- **Katalog:** Die Seite *Erweiterungsmodule* ist neu aufgebaut (Tabs Installiert, Katalog, Herausgeber-Schlüssel; Filter, Detailansicht, manuelle Installation als Dialog). Der Katalog wird aus dem neuesten Release geladen, die URL ist für Mirror/Air-Gap änderbar (`GET/PUT /api/v1/modules/catalog`, `POST /api/v1/modules/catalog/{id}/install`); ohne Verbindung gilt der mitgelieferte Katalog. Zielsystem- und DNS-Formulare ordnen Module ihrer Kategorie zu und verweisen auf den Katalog.
- **Windows-DNS über den Agent:** neuer eingebauter DNS-Provider, der den TXT-Eintrag per Agent-Auftrag (`Add-/Remove-DnsServerResourceRecord`) auf einem Windows-DNS-Server setzt – ohne TSIG und ohne eingehende Ports.
- **Achtung bei der Umstellung:** Azure DNS: Zugangsdaten der App-Registrierung (Tenant-ID, Client-ID, Secret) neu eintragen. PowerDNS verlangt HTTPS; das Feld `server_url` heisst jetzt `base_url` (wird automatisch umbenannt); der alte Typ „Infoblox“ sprach immer die PowerDNS-API und wird zum PowerDNS-Modul – für echtes Infoblox gibt es das neue Modul Infoblox WAPI. Das Zielsystem „VMware ESXi“ entfällt (fehlerhaft) – nutze vCenter oder SSH. Exoscale braucht das neue Pflichtfeld „Zone (Domain)“; der eingebaute Treiber war fehlerhaft. Die Module beginnen mit Version 0.1.0 und erhalten 1.0.0 erst, wenn sie an einem echten System geprüft sind.
- Die Beispielmodule unter `docs/examples/` für Palo Alto, deSEC und DigitalOcean sind entfernt; sie sind jetzt offizielle Module.

### Behoben
- Der LDAP-CDP-Publisher meldet sich jetzt am Verzeichnis an (Simple Bind über LDAPS) und ersetzt die CRL per LDAP-Modify; bisher fehlte die Anmeldung.
- Agent-Aufträge lassen sich nur noch für Agenten des eigenen Mandanten anlegen.
- **Sicherheit & Mandantenisolation gehärtet:** Windows-CA (`:8445`) erzwingt Template-/SID-Freigaben, `BasicConstraints CA=FALSE`, 2048-Bit-RSA-Minimum und Brute-Force-Schutz; `SSHWebserverConnector`/`HAProxyConnector` validieren Remote-Befehle über eine Allowlist und `ValidateConfig`; Secrets von CRL-Publishern (`CredentialsSealed`), Alert-Kanälen (`TicketHMACKey`, `M365ClientSecret`) und Entra SSO (`EntraClientSecret`) werden in SQLite mit versiegelt und atomar bei Moduswechsel (inkl. TOTP-Secrets und Agent-Jobs) migriert.
- **SSRF-, DoS- & Auth-Schutz:** Einheitlicher `netguard`-IP-Filter für Module, Webhooks, Publisher, ACME-HTTP-01 und DNS-Checks (inkl. SMTP-CRLF-Schutz); MFA-Neu-Einrichtung ist bei aktivem TOTP gesperrt (`409`) und Secret-/Recovery-Änderungen invalidieren aktive Sessions; ACME-Server (Nonce-Obergrenze, Double-Finalize-Schutz, CSR-Schlüsselstärke), OCSP-Responder (Nonce-Längen-/Rate-Limit und Batch-Cap), Entra-OIDC-Anmeldung (`state`-Cookie + unveränderliche `oid`-Bindung), Brute-Force-Spray-Schutz, Argon2id-Concurrency-Limit, `ActivateExternalSubCA`-Schlüsselprüfung und fail-closed IP-Allowlists wurden nachgeschärft.
- **Agent, Scheduler & i18n:** `agent_linux` beschränkt Zielpfade auf erlaubte Systemverzeichnisse ohne Symlink-Verfolgung; PowerShell-Installer übergeben PFX-Einmalpasswörter über Prozess-Umgebungsvariablen statt CLI-Argumente, `NTDS\My` nutzt den echten Dienstspeicher, und `agent_update` prüft OS/Architektur, Downgrade-Schutz und mTLS-Grenzen; Scheduler-Deduplizierung, Renewal-Locks, fehlende i18n-Schlüssel in UI/`check-i18n.mjs` und die getrennten CI-Release-Jobs (`release.yml`) bzw. `Dockerfile`-Prüfungen (`go mod verify`, Port `8446`) wurden bereinigt.
- **Natives SSH/SCP, Store-Wartung & Web-UI:** `SSHWebserverConnector`, `HAProxyConnector` und der `sftp_scp`-CRL-Publisher nutzen jetzt natives `golang.org/x/crypto/ssh` (inkl. optionalem `host_key_fingerprint`-Pinning und `netguard`, lauffähig im Distroless-Container ohne `ssh`/`scp`); Agent-Heartbeats werden auf 5 Minuten gethrottelt, abgeschlossene Agent-Jobs (7 Tage) und gelöste Incidents (30 Tage) automatisch bereinigt, und `CreateTenant` liefert eine isolierte Kopie zurück. Das Frontend bricht veraltete Requests per `AbortController` ab, zeigt Fehler beim Laden von Zielen/Monitoring, ergänzt `<Field>`-Labels in SSO-/CRL-Publisher-Formularen, nutzt geteilte Download-Helfer und lädt Routen lazy per Code-Splitting; neue Unit-Tests für `sshutil`, `deploy`, `connectors`, `config` und `store`, plus README-/SBOM-Update.

---

## [0.9.7-alpha] – 2026-12-09

### Geändert
- **Ablaufende Zertifikate schneller erledigen:** Filter „Läuft bald ab (≤ 21 Tage)“ in der Zertifikatsliste (`#/vault/expiring`), auf den die Dashboard-Kacheln „Ablauf-Warnung“ und „Kritisch“ führen. Bald ablaufende, erneuerbare Zertifikate haben in der Liste eine Schaltfläche „Erneuern“ (öffnet die Detailansicht mit der Sperrfrist). Die Zertifikatsliste der API liefert dafür `renewable` mit. „Zielsystem oder Agent anbinden“ gilt in beiden Einrichtungsspuren als ein Schritt; Escape schliesst das Menü „Neues Zertifikat“.
- **Windows-Agent als Dienst mit einem Befehl:** `autocert-agent --service install|uninstall|status` richtet den Agent als Windows-Dienst ein (Autostart, Neustart bei Fehler). Nach der Registrierung bietet die Oberfläche ein Installationsskript an (`install-agent.ps1` bzw. `install-agent.sh` mit systemd), das Zertifikat, Schlüssel und CA einbettet – keine Zugangsdaten nötig. Die ausstellende CA wird automatisch gewählt, wenn es genau eine gibt; das Zielsystem-Formular bietet nur passende Agenten an.
- **Windows ohne Agent (WinRM):** neues Zielsystem „Windows Server per WinRM“ über HTTPS (5986) mit NTLM-Anmeldung (Benutzer und Passwort, versiegelt gespeichert) und optionalem Fingerabdruck-Pinning. Das Zertifikat wird als PFX mit Einmalpasswort übertragen und in `LocalMachine\My` importiert, optional mit IIS- oder RDP-Bindung. Ersetzt die nicht funktionsfähige Vorlage „WinRM JEA“. Neue Abhängigkeit `github.com/Azure/go-ntlmssp`.
- **Übersichtlichere Navigation:** „ACME für Clients“ und „Windows AD / GPO“ sind unter *Client-Zugang* zusammengefasst, „Benutzer“ und „SSO“ unter *Benutzer & Anmeldung*, die Firewall-Matrix ist *System › Netzwerk & Firewall*, der TLS-Scanner ist *Überwachung › Einmal prüfen*, das Konto öffnet sich über den Namen oben rechts. „Einrichtung“ erscheint mit Fortschritt im Menü, solange sie offen ist. Alte Adressen leiten weiter.
- **Formulare aufgeräumt:** Öffentliche Zertifikate in der Reihenfolge Konto → DNS → Bestellen; DNS-Provider-Formular und CNAME-Rechner auf Abruf; System-Grundeinstellungen in Abschnitten; abweichende CRL-URLs der Sub-CA und Erklärgrafiken zugeklappt; Dashboard mit „Neues Zertifikat“-Menü und getrennten Kacheln für kritische Zertifikate und gestörte Endpunkte. Texte vereinheitlicht und falsche Verweise korrigiert.
- **Auffällige Warnungen bei folgenschweren Einstellungen:** Eine CRL-/OCSP-Basis-URL auf localhost, nötige Neustarts und Adresswarnungen erscheinen als deutliche Hinweisbox mit Aktion (auch auf dem Dashboard). Vor dem Speichern von Änderungen an CRL-Basis-URL, Admin-Zugriff oder abgeschalteten Modulen fragt AutoCert nach; die CRL-URLs bestehender CAs sind bei Standardwerten zugeklappt und mit Kopieren-Knopf versehen.
- **Zertifikatsprüfung:** Die Detailansicht prüft Kette, Gültigkeit, passenden privaten Schlüssel, Schlüsselstärke, Sperr-URLs und Sperrstatus, zeigt alle Details (SANs, Verwendungen, CDP/OCSP/AIA) und die Kette mit Fingerabdrücken. Optional lädt „CRL online prüfen“ die eingetragene CRL (Recht `monitoring:probe`). Neue API `GET /api/v1/certificates/{id}/inspect`.
- **Agent als Container:** Nach der Registrierung gibt es eine `docker-compose.yml` mit eingebetteten Zertifikaten; das Image entsteht mit `docker build --target agent`. Gedacht als Relay in andere Netzzonen und zur Dateiablage in Volumes (Handbuch Kapitel 5).
- **Texte und Hilfen:** einheitliche Begriffe (ausstellende Sub-CA, ACME-Konto, Verteilen, Zertifikate), Fachbegriffe aus den Beschriftungen in Hinweise verschoben, Schritt-für-Schritt-Hilfen je DNS-Provider, Feldhinweise in den Zielsystem-Vorlagen, Hilfen zu ACME-Vorlagen (Staging, Produktion, EAB) und CRL-Publishern. Zielsystem- und DNS-Vorlagen erscheinen in der englischen Oberfläche auf Englisch.
- **Komfort:** Schnellsuche mit Strg+K (Seiten, Zertifikate, Zielsysteme, CAs); das „?“ öffnet das Handbuchkapitel zur aktuellen Seite; die Zertifikatsdetails zeigen „Verteilt auf“ und „Auf Zielsystem verteilen“ (auch nach einer Bestellung, mit vorbelegtem Zertifikat); „Alle erneuern“ im Filter „Läuft bald ab“; einheitliche Kopieren-Knöpfe.

### Behoben
- Agenten (Skript, Dienst, Container) vertrauen jetzt dem TLS-Zertifikat des Servers; bisher brach die Verbindung mit „certificate signed by unknown authority“ ab, wenn der Server ein eigenes Zertifikat nutzte.
- Der Verteilstatus eines Zielsystems mit Agent bleibt nicht mehr dauerhaft auf „wartet auf Agent“, sondern zeigt das Ergebnis des Auftrags.

---

## [0.9.6-alpha] – 2026-12-08

### Geändert
- **Oberfläche auf den Betrieb ausgerichtet:** Zertifikatsliste zeigt die Restlaufzeit farbig und sortiert nach Ablauf; Status und Typen sind übersetzt; auf dem Handy als Karten. „Neues Zertifikat“ führt zentral zu interner Ausstellung, öffentlicher Bestellung oder Import. Warnung vor dem Ausstellen, solange die Sperrlisten-URL auf localhost zeigt. Dashboard: Kennzahlen zuoberst und anklickbar, „Läuft als Nächstes ab“ statt Port-Übersicht, „Erste Schritte“ zuklappbar. Seitentitel wie im Menü, einheitliche Kopfzeilen, kürzere Untertitel; Formulare für Zielsysteme und Monitoring-Endpunkte auf Abruf, Monitoring-Formular mit sichtbaren Beschriftungen.
- **Erweiterungsmodule:** Zielsysteme und DNS-01-Provider lassen sich ohne Release als deklaratives Modul (`module.json`, kein Code) nachrüsten – per ZIP-Upload oder aus einem GitHub-Release. Strenge Prüfung (Felder, Platzhalter, Pfade, ein Host, Grenzen für Grösse und Zeit), optionale Ed25519-Signatur mit vertrauenswürdigen Herausgeber-Schlüsseln, Prüfseite mit allen Aufrufen; aktiv erst nach Freigabe durch einen Superadmin, neue Versionen erst nach erneuter Freigabe. CLI: `module-check`, `module-keygen`, `module-sign`. Fertige Module unter `docs/examples/`: deSEC, DigitalOcean (DNS) und Palo Alto PAN-OS (Zielsystem). Siehe Handbuch-Kapitel „Erweiterungsmodule“.
- **Erste Schritte überspringen:** Schritte, die nicht gebraucht werden (z. B. Verteilung ohne Agent), lassen sich im Dashboard und im Assistenten überspringen und wieder aufnehmen; sie zählen im Fortschritt als erledigt.
- **Schnellere Bestellungen mit mehreren Namen:** Alle TXT-Einträge werden zuerst gesetzt und gemeinsam auf den Nameservern abgewartet, danach werden alle Challenges ausgelöst. Die Zone wird auch über Resolver gefunden, die bei NXDOMAIN keine Autoritätssektion liefern (z. B. Dockers 127.0.0.11) – vorher wurde dann der rekursive Resolver statt der autoritativen Nameserver gefragt, und negative Caches liessen die Prüfung scheitern. Bei Bestellungen mit mehreren Namen werden alle TXT-Einträge wieder gelöscht, nicht nur der letzte.
- **DNS-Server pro Zone (Split-DNS):** Unter *System › Zugangspunkte* lässt sich je Zone ein DNS-Server eintragen; er gilt für dns-01 des internen ACME sowie für CAA-, Propagations- und DNS-Prüfungen. Server-Einträge werden jetzt geprüft (400 bei ungültigem Host/Port).
- **Keine Autofill für Geheimnisse:** Passphrasen, API-Tokens, Client-Secrets und Exportpasswörter werden von Browser und Passwort-Managern weder eingefüllt noch zum Speichern angeboten (ausser bei der Anmeldung).
- **Öffentliche Bestellungen nachvollziehbar:** Bestellungen laufen als Hintergrund-Job mit Schrittprotokoll im WebGUI und im Server-Log, inklusive der Begründung der CA bei einer fehlgeschlagenen Validierung; Verlauf der letzten Bestellungen. Vor der Challenge wartet AutoCert, bis alle autoritativen Nameserver den TXT liefern. Challenge-Zonen ohne Punkt (vom Browser eingefüllte Werte wie `admin`), ein fehlender Alias-CNAME und vom Wildcard schon abgedeckte Namen werden vor der Bestellung gemeldet. DNS-Provider lassen sich bearbeiten und ohne CA testen („DNS-01 testen“). **Breaking:** `POST /api/v1/certificates/public` antwortet mit `202 {"job_id"}`; Ergebnis über `GET /api/v1/acme-jobs/{id}`.
- **Grundeinrichtung zuerst:** Eine eigene Onboarding-Spur fragt Server-Adresse, CRL-/OCSP-Basis-URL und Module ab, bevor öffentliche oder interne Zertifikate eingerichtet werden; Dashboard und Client-Zugang warnen, solange die Adresse `localhost` ist. **Breaking:** Eine geänderte Server-Adresse (`base_domain`) gilt erst nach einem Neustart (`restart_required`); das selbst erzeugte TLS-Zertifikat wird dann für den neuen Namen neu erstellt.
- **Module schaltbar:** Interne PKI und öffentliches ACME lassen sich abschalten – aber nur, solange keine gültigen Zertifikate aus der Quelle existieren (sonst 409). Bei abgeschalteter PKI antwortet der interne ACME-Server mit 503.
- **Root-CA und Sub-CA auf eigenen Seiten** (`#/pki/root`, `#/pki/sub`), alle CA- und Ausstell-Formulare mit sichtbaren Labels, Einheiten und Hilfetexten.
- **Alarmierung:** Übersicht der aktiven Kanäle, Kanäle einklappbar. Die Versionsnummer in der Seitenleiste öffnet den Changelog; die Bezeichnung „Zero-Inbound PKI Suite“ und die Listener-Zeile sind entfernt.
- **GUI nach Ziel geordnet:** Seitenleiste in Zertifikate, Quellen (öffentliche CAs, interne CA), Client-Zugang (neue Seite „ACME für Clients“ mit allen EAB-Tokens und den Public-Proxy-URLs; Windows AD/GPO), Verteilung, Überwachung und Administration (SSO jetzt eigene Seite). Externe Sub-CA-Aktivierung und CRL-Publisher liegen bei der internen CA. Ein Onboarding im Dashboard mit Spuren für öffentliche Zertifikate, interne PKI und Sicherheit ersetzt den Quickstart-Dialog. Adressen `#/<seite>/<reiter>` machen Zurück-Taste und Direktlinks möglich; nach einer Bestellung führt „Jetzt verteilen“ weiter, fehlende Schritte sind verlinkt.
- **SBOM wird erzeugt statt gepflegt:** `make sbom` (Syft per Docker) schreibt `SBOM.cdx.json` mit exakten Versionen; der Release-Workflow hängt sie zusätzlich ans Release. Wird ein Release über die GitHub-Oberfläche angelegt, lädt der Workflow die Dateien jetzt hoch statt abzubrechen.
- **Datenbank: nur noch eingebettetes SQLite.** Docker Compose startet nur noch den Server; Daten liegen im Volume `autocert_data`. Ein weiteres Backend lässt sich später über das Interface `StateBackend` anbinden. `autocert-update.sh` sichert vor dem Update `/data` verschlüsselt.
- **Neue Passwörter werden bestätigt:** Passwort ändern (auch der erzwungene Wechsel), Benutzer anlegen und die Root-Passphrase verlangen eine Wiederholung und lassen sich ein- und ausblenden; bei Abweichung sendet das Formular nicht ab.
- **Client-Zugang pro Quelle:** Die Seite „ACME für Clients“ zeigt je Sub-CA und je DNS-Provider die Verzeichnis-URL, den Schalter „EAB verlangen“ samt Domains/Quell-Netzen und beim Proxy das ACME-Konto. EAB-Tokens werden für eine Sub-CA oder direkt für den Public-Proxy eines DNS-Providers erzeugt, optional mit Quell-Netzen.
- **Ein Zertifikatsinventar:** Die doppelte Liste „Ausgestellte Zertifikate“ unter Interne CA entfällt (Link ins Inventar). Das Inventar filtert nach Quelle (`#/vault/internal_ca` usw.), die Detailansicht hat eine eigene Adresse `#/vault/<id>`.
- **Breaking – CRL-, OCSP- und AIA-URLs pro CA:** Die CA-Tabelle zeigt die wirksamen URLs und hat einen Editor für alle drei Listen, auch für die Root-CA (deren URLs stehen in den Sub-CA-Zertifikaten). Eigene URLs **ersetzen** jetzt die Standard-URL aus der globalen Basis-URL statt sie zu ergänzen; wer beide will, trägt beide ein. Standard-AIA ist `<Basis>/ca/<slug>.crt`; der CRL-Listener (:8080) liefert CA-Zertifikate unter `/ca/<slug>.crt` (DER) und `.pem`. Erlaubt sind nur absolute http(s)-URLs, für CRL auch ldap.
- **Ports ehrlich angezeigt:** Die Firewall-Matrix und die ACME-URLs in der GUI nehmen die gespeicherten Ports. Solange sie vom laufenden Server abweichen, zeigen Matrix (`restart_pending`), Dashboard und System einen Hinweis „Neustart nötig, in Docker auch die Port-Zuordnung anpassen“ (`restart_required` in `/api/v1/system/info`).
- **Alarmierung übersichtlich:** eine Karte pro Kanal (Teams, SMTP, Microsoft 365, Ticket-Webhook) mit Status, Hilfetext und eigenem Test-Knopf (`POST /api/v1/monitoring/alerts/test` mit optionalem `channel`). Ein Abschnitt erklärt, wann alarmiert wird.
- **Schritt-für-Schritt-Assistenten:** Die Onboarding-Spuren öffnen `#/wizard/<spur>/<schritt>` mit eingebetteten Formularen und Hilfetexten. Die Spur „Interne PKI“ beginnt mit der CRL-Basis-URL und enthält ein Test-Zertifikat, die Spur „Sicherheit“ die Alarmierung. Beim Anlegen einer Root-CA warnt die GUI, solange die Basis-URL auf localhost zeigt.
- **Firewall-Matrix:** Der Windows-CA-Port kommt aus der Konfiguration statt fest 8445. Der Listener-Schlüssel `enroll_acme_mtls` in `/api/v1/system/info` heisst jetzt `enroll_acme` (Port 8444 ist kein mTLS).

### Sicherheit
- **Breaking – EAB-Domain-Muster präzise:** `nas*` war ein reiner Präfixvergleich und erlaubte auch `nas.evil.com`. Erlaubt sind jetzt exakte Namen, `*.example.com` (Subdomains, nicht die Domain selbst), ein Platzhalter nur im ersten Label (`nas*.example.com`) und `*`; andere Muster werden beim Speichern abgelehnt. Gespeicherte Muster wie `nas*` passen nur noch auf einstufige Namen.
- **Eingabevalidierung:** Slug, CN/O/OU, Land, Algorithmus, Laufzeiten und SANs beim Anlegen von CAs und beim Ausstellen werden geprüft (400 statt stiller Korrektur, z. B. unbekannter Algorithmus → P-256 oder verworfene IP-SANs).
- **Normen:** KeyUsage `KeyEncipherment` nur bei RSA; Seriennummern nie 0; OCSP gibt die Nonce zurück (RFC 8954), setzt den Sperrgrund, prüft den Aussteller-Hash (sonst `unauthorized`) und beantwortet alle Anfragen einer Liste; ACME-Rate-Limits antworten mit `urn:ietf:params:acme:error:rateLimited`.
- **ACME-Server nach RFC 8555 gehärtet:** JWS-Signaturen und Nonces werden geprüft (bisher nur dekodiert – wer eine Konto-ID kannte, konnte als dieses Konto bestellen). Konten sind an ihre Sub-CA bzw. ihren Proxy gebunden, Order, Authz, Challenge, Finalize und Zertifikatsdownload gehören dem bestellenden Konto. CSRs müssen genau die Namen der Order enthalten (keine IP-/E-Mail-SANs), abgelaufene EAB-Tokens werden abgelehnt, Widerruf wirkt sofort. Neu sind die von Clients wie certbot/lego benötigten Ressourcen `acct`, `order` und `chall` mit echter `http-01`-Prüfung.
- **Public-ACME-Proxy mandantensicher:** Ein EAB-Token gilt nur für den DNS-Provider, für den es ausgestellt wurde, und der Provider muss zum Mandanten des Tokens gehören.
- **Breaking:** Interne Sub-CAs verlangen jetzt standardmässig EAB (bisher waren Konten ohne EAB ohne Einschränkung erlaubt). Proxy-EAB-Tokens werden neu für einen DNS-Provider statt für eine Sub-CA erstellt.

### Neu
- **Interner ACME mit `dns-01`:** Authorizations bieten `http-01` und `dns-01` an, Wildcards per `dns-01` ohne Vorautorisierung. DNS-Server für die Prüfung in *System* einstellbar. `http-01` folgt Weiterleitungen nur auf Port 80/443, höchstens 10.
- **ACME-Konten des internen Servers überstehen Neustarts.**
- **Erneuern mit gleichen Werten** (`POST /api/v1/certificates/{id}/renew`): neues Zertifikat mit gleicher CA, Profil, Namen und Laufzeit, Ziele werden umgehängt und neu verteilt; das alte lässt sich nach n Tagen sperren (`superseded`).
- **Alarme** für ablaufende Zertifikate, fehlgeschlagene Erneuerungen und Verteilungen; sie lösen sich bei Erfolg selbst auf.
- **Backup-Download mit Passwort** (*System › Sicherheit*, Superadmin): eine `.acbk`-Datei mit Zustand, Audit-Kette und Master-Key (Argon2id + AES-256-GCM). Wiederherstellen offline mit `autocert-cli backup-restore` (Kapitel 02).
- **DNS-Prüfung:** CAA (RFC 8659), DNSSEC und Nameserver-Konsistenz auf Knopfdruck beim Bestellen, CAA zusätzlich vor jeder öffentlichen Bestellung und täglich mit Alarm (Kapitel 03).
- **Code Signing:** neues Zertifikatsprofil und optionale Authenticode-Signatur der Windows-Binaries (`make dist-windows SIGN_PFX=…`, Release-Secrets `WINDOWS_SIGN_PFX_B64`/`WINDOWS_SIGN_PASSWORD`).
- **EAB optional pro Quelle:** Sub-CAs und Public-Proxy-Provider können Konten ohne EAB zulassen – begrenzt auf Domains und Quell-Netze (`PUT /api/v1/pki/cas/{id}/acme-access`, `PUT /api/v1/dns-providers/{id}/acme-access`).
- **ACME-Konto für den Proxy wählbar:** pro DNS-Provider statt „erstes Konto des Mandanten“.
- **Anmeldung per AD (LDAPS) und Entra ID:** In *Benutzer & RBAC* wird pro Konto die Quelle gewählt (lokal, AD, Entra); AD-Konten melden sich mit dem Domänenpasswort an (LDAPS-Bind), Entra-Konten über „Mit Microsoft anmelden“ (Authorization Code mit PKCE, ID-Token per JWKS, Audience, Ablauf und Nonce geprüft). Das Sitzungs-Token wird über einen Einmal-Code übergeben und steht nie in der URL. Konten werden vorab angelegt; eine Gruppen-zu-Rollen-Zuordnung gibt es noch nicht.
- **Verantwortlich und Notiz für alle Zertifikate:** in der Detailansicht bearbeitbar (`PATCH /api/v1/certificates/{id}`, Recht `issue_cert`), im Inventar sichtbar und durchsuchbar.
- **Hinweise zu Schlüsselalgorithmen:** unter jeder Algorithmus-Auswahl ein Kompatibilitätstipp (ECDSA vs. RSA, ESXi, Appliances, Profile wie Domain Controller), bei CAs mit Hinweis zur ganzen Kette.
- **`make e2e`:** End-to-End-Tests mit Docker – AutoCert mit lego, Pebble und BIND: interner ACME mit/ohne EAB, CDP/OCSP/AIA, Sperrung über CRL und OCSP, öffentliche Bestellung per DNS-01 und Public-Proxy.

### Behoben
- **Heller Modus:** Bestätigungsdialoge (Sperren, Erneuern, Löschen …) zeigten weissen Text auf weissem Grund, weil sie die dunkle Textfarbe von `<body>` erbten. Helle Akzent- und Grautöne (z. B. Warnungen in Bernstein) werden im hellen Modus abgedunkelt; alle Texte erreichen mindestens 3:1 Kontrast.
- **Automatische Erneuerung lief nie:** Der Scheduler erneuerte nur Status `active`, ausgestellt wird aber `issued`; öffentliche Zertifikate wurden gar nicht automatisch erneuert. Beides funktioniert jetzt.
- **Public-ACME-Proxy:** bestellte mit eigenem Schlüssel statt mit dem CSR des Clients – der Client erhielt ein Zertifikat für einen Schlüssel, den er nicht besass.
- **CRL-Aktualisierung im Scheduler** verwendete die Mandanten- statt der CA-ID.
- **Öffentliche Bestellung:** Finalize wurde vor `ready` gesendet und schlug je nach Timing mit `orderNotReady` fehl.
- **OCSP:** Antworten enthielten das CA-Zertifikat ohne Delegation; Go-Clients (`x/crypto/ocsp`) lehnten sie mit „bad OCSP signature“ ab.
- **RFC 2136:** Die TSIG-Signatur der DNS-Updates entsprach nicht RFC 8945 und wurde von BIND abgelehnt.
- **Test-Alarm:** meldete immer Erfolg; Fehler des Kanals (auch HTTP-Statuscodes ≠ 2xx) werden jetzt angezeigt.

---

## [0.9.5-alpha] – 2026-12-08
### Architektur, Qualität & Mehrsprachigkeit
- **Durchgängige i18n der Web-UI:** Alle UI-Texte (~760 Stellen) liegen typsicher in `web/src/i18n/locales/{de,en}/<namespace>.ts` (Platzhalter `{name}`, Fallback Deutsch); `npm run check:i18n` prüft Katalogparität, Platzhalter, Verwendung und hartkodierte Texte und läuft im Docker-Build.
- **API-Fehler serverseitig übersetzt:** Neues Paket `internal/i18n`; die Web-UI sendet `Accept-Language`, Antworten enthalten `{"error": "<übersetzt>", "code": "msg.…"}` mit stabilem Code. Betrifft ~170 Handler-Meldungen sowie Fehler aus Store, Auth, PKI, Deploy und Probe; Middleware-Abweisungen (IP-ACL, Rate-Limit) ebenfalls.
- **Dokumentation vollständig zweisprachig:** `docs/de` und `docs/en` mit identischen, englischen Dateinamen; fehlende bzw. verkürzte englische Kapitel (00, 01, 03–07, Changelog) ergänzt; Parität per Test abgesichert. Kein kopierter Doku-Ordner mehr unter `internal/`.
- **Struktur:** `App.tsx` (2764 → ~640 Zeilen) in Shell, `app/useAppState` + `useApp()` und Feature-Views zerlegt; Dateien in `features/`, `components/`, `lib/`, `api/` mit durchgängiger PascalCase-Benennung. Go: `repository.go` und `listeners.go` nach Fachgebieten getrennt (`repo_*.go`, `handlers_*.go`, `routes.go`, `middleware.go`, `respond.go`), Server-Start von Bootstrap/Backup getrennt.
- **Aufräumen:** veraltete Vanilla-UI unter `internal/ui/dist` und doppelte Doku-Kopien entfernt; toter Code entfernt (`noUnusedLocals` aktiv); `.gitattributes` auf LF vereinheitlicht; `.env.example` aktualisiert; `package-lock.json` ergänzt, Docker-Build nutzt `npm ci`.
- **Werkzeuge:** `Makefile` (`make check`, `make docker-check`), CI-Pipeline (`.github/workflows/ci.yml`: gofmt, vet, staticcheck, Tests, Windows-Builds, tsc, i18n, `npm audit`, Docker-Build), `staticcheck.conf`, `CONTRIBUTING.md`.

- **GUI überarbeitet:** responsive Shell (Seitenleiste als ausklappbares Menü unter 1024 px, Escape schliesst), kompakte Kopfleiste ohne umbrechende Chips, Toasts unten rechts (verdecken die Navigation nicht). Dashboard mit aktuellen 5 Listenern inkl. Modulstatus (die Anzeige „4-Port“ war veraltet) und einer „Erste Schritte“-Checkliste. Hinweis in der Internen CA, solange keine aktive Issuing Sub-CA existiert. Barrierefreiheit: Landmarken, Skip-Link, `aria-current`, Live-Regionen für Meldungen, sichtbarer Tastaturfokus, `prefers-reduced-motion`. Behoben: horizontaler Überlauf durch lange `<option>`-Texte; Versionsanzeige aus `package.json` statt hartkodiert.
- **Grosse Views zerlegt:** PublicAcme, Vault, Targets, Monitoring, PKI und System als Tab-Komponenten mit eigenem Zustands-Hook und Kontext (grösste Datei 519 statt 1041 Zeilen); Shell in `components/layout/` (Sidebar, Topbar, Toasts, Hinweisbanner), Anmeldung in `features/auth/`, Routing in `app/AppRoutes.tsx`.

### Sicherheit
- **Agent-Listener (:8446) erzwingt mTLS:** Client-Zertifikat Pflicht; Kettenprüfung gegen Mandanten-CAs (EKU `clientAuth`), Widerrufsprüfung und Fingerabdruck-Bindung an die `agentID`. Agenten ohne mTLS-Zertifikat können sich nicht mehr verbinden; die CA-Auswahl beim Anlegen ist Pflicht. Der generierte Startbefehl zeigt jetzt auf den Agent-Port statt auf :8444.
- **Agent-Jobs:** Nutzlast (Private Key, Zugangsdaten) liegt nur noch mandantenverschlüsselt im Zustand, wird erst bei der Auslieferung entschlüsselt und nach Quittierung gelöscht; nicht abgeholte Jobs verfallen nach 24 h, verwaiste Leases werden nach 10 min erneut ausgeliefert.
- **Sitzungen:** Idle-Timeout 30 min mit Sliding-Refresh (`POST /auth/refresh`), absolute Obergrenze 8 h, serverseitiger Logout (`POST /auth/logout`). Jede Anfrage prüft Existenz, Sperrstatus und `token_version` des Kontos – Löschen, Sperren, Rollen-/Mandantenwechsel sowie Passwort- und MFA-Änderungen entwerten bestehende Sitzungen sofort.
- **Rate-Limiting wird jetzt durchgesetzt:** Token-Bucket pro Quelladresse und Listener (Burst = 3 × RPS, mindestens 20; IPv6 pro /64; CRL/OCSP ×4 wegen NAT/Proxy), Antwort `429` mit `Retry-After`. Die Einstellung wirkt sofort, ohne Neustart (ebenso die Bruteforce-Parameter).
- **Authentifizierung gehärtet:** Passwörter müssen eine Richtlinie erfüllen (≥ 10 Zeichen, nicht der Benutzername, keine verbreiteten Passwörter); neue Konten und Admin-Passwort-Resets erzwingen beim ersten Login einen Passwortwechsel. TOTP-MFA wird für Administratoren empfohlen (Hinweis in der Konto-Ansicht); mit `AUTOCERT_REQUIRE_ADMIN_MFA=true` lässt sie sich erzwingen – dann erlaubt eine eingeschränkte Sitzung bis zur Einrichtung nur Passwortwechsel und MFA-Einrichtung. TOTP-Codes sind einmalig (Replay-Schutz) und werden zeitkonstant verglichen; fehlt das Geheimnis, schlägt die MFA geschlossen fehl. Neu: einmalige **Wiederherstellungscodes** (10, als Hash gespeichert, Neuerzeugung mit Passwortbestätigung). Das TOTP-Geheimnis wird bei der Einrichtung serverseitig gehalten (der Client kann kein eigenes vorgeben). Das generierte Initial-Passwort steht nicht mehr im Log, sondern in `<Datenverzeichnis>/initial-admin-password.txt` (0600) und wird nach dem ersten Passwortwechsel gelöscht. Der Bruteforce-Schutz ist gestuft (IP, Benutzer+IP, Benutzer), sodass ein einzelner Angreifer ein Konto nicht allein sperren kann.
- **Backups, Audit-Log, Netzwerkrand:** Backups sind jetzt immer AES-256-GCM-verschlüsselt (zuvor Klartext, wenn die DB-Feldverschlüsselung aus war), werden atomar geschrieben und per Entschlüsselung geprüft; Fehler werden geloggt und auditiert (`backup.failed`), die Aufbewahrung (`AUTOCERT_BACKUP_RETENTION_DAYS`) wird angewendet. Audit-Einträge tragen einen HMAC (Schlüssel aus dem Master-Key abgeleitet), sodass ein Angreifer mit reinem DB-Zugriff die Hashkette nicht neu berechnen kann; die Prüfung verifiziert ihn. Alle Listener haben Read-/Idle-Timeouts sowie Header- und Body-Limits (8 MiB, CRL/OCSP 64 KiB). Teams-/Ticket-Webhook-URLs werden in API-Antworten maskiert. SSH-/SCP-Konnektoren und der SCP-CRL-Publisher validieren Benutzer, Host, Port und Pfade und setzen `--` vor das Ziel (keine Option-Injection). Der Agent führt nur noch freigegebene Reload-Kommandos aus (`systemctl reload/restart <Unit>`, `service … reload`, `nginx -s reload`, `apachectl graceful`), ohne Shell; weitere exakte Kommandos lassen sich lokal über `AUTOCERT_AGENT_ALLOWED_RELOAD` (`;`-getrennt) freigeben.
- **LDAP-Bind (AD-Login/Test):** korrekte BER-Längenkodierung für lange DNs/Passwörter und strikte Auswertung der BindResponse (Message-ID, Result-Code) statt Bytemuster-Suche.
- **Backup-Werkzeuge:** `autocert-cli backup-verify <datei.enc>` prüft ein Backup offline (Entschlüsselung + Authentizität, Master-Key aus `AUTOCERT_MASTER_KEY_FILE`); `backup-extract <datei.enc> <out.json>` schreibt den entschlüsselten Snapshot (0600, überschreibt nie).
- **SSO-Hinweis:** Die SSO-Einstellungen nennen jetzt, was tatsächlich aktiv ist (Web-Login nur lokal; AD für Windows-CA-Anmeldung und Verbindungstest; Entra-ID-Login noch nicht abgeschlossen).
- **Windows-Binaries:** `make dist-windows` baut `autocert-server.exe`, `autocert-cli.exe` und `autocert-agent.exe` (Docker und `make`, UI eingebettet, mit `SHA256SUMS.txt`); der neue Workflow `release.yml` hängt bei `v*`-Tags Linux-/Windows-Binaries an das GitHub-Release (unsigniert). Er bricht ab, wenn der Tag nicht zur Version im Code passt.
- **CRL/OCSP-Cache:** Öffentliche Endpunkte signieren nicht mehr bei jeder Anfrage (CPU-DoS). CRL 10 min, OCSP 5 min; Widerruf, Scheduler und manuelles Veröffentlichen erzwingen eine neue CRL und verwerfen die OCSP-Antworten.
- **CRL-Nummer (RFC 5280 §5.2.3):** war immer `1`, steigt jetzt pro ausgestellter CRL streng monoton und wird persistiert.
- **Bruteforce-Schutz auch für „Passwort ändern“ und „MFA deaktivieren“** (eigene Zähler, sperren das Login nicht); Zähler-Tabelle wird bereinigt; Login-Timing bei unbekannten Benutzern angeglichen (keine User-Enumeration per Antwortzeit).
- **RBAC – Geheimnisse in API-Antworten (Sicherheitslücke):** Listen-/Detail-Endpunkte für Zertifikate, CAs, Mandanten, Targets, CRL-Publisher und Agenten gaben die Store-Strukturen roh zurück – inkl. `private_key_sealed`, `credentials_sealed` und dem Tenant-`wrapped_dek`. Jeder Leser (auch `TenantAuditor`) konnte damit die versiegelten Schlüssel abgreifen und so die Berechtigungsprüfung des Exports umgehen; im Klartext-Modus (v=0) wären es die Schlüssel selbst gewesen. Die API liefert diese Felder nicht mehr aus (von `wrapped_dek` bleibt nur `v` für die GUI).
- **RBAC – neue Berechtigungen:** `certs:export_key` (Export privater Schlüssel: nur `PKIOperator`, `TenantAdmin`, `GlobalSuperAdmin`; `DeployOperator` darf ausrollen, aber nicht herunterladen; verweigerte Versuche werden auditiert) und `monitoring:probe` (aktive TLS-Prüfung beliebiger Hosts: nicht mehr für Auditoren). `GET /system/settings` nur noch für globale Rollen.
- **Probe-Härtung:** Link-Local-/Multicast-/Unspecified-Ziele (Cloud-Metadaten 169.254.169.254) werden beim Verbindungsaufbau verweigert (auch gegen DNS-Rebinding); Portbereich wird geprüft.
- **GUI – Bestätigungsdialoge:** Zertifikat widerrufen (Grund wählbar statt fest „Key Compromise“, CN muss eingetippt werden), Benutzer/Agent/ACME-Account löschen (Name eintippen), Target/DNS-Provider/CRL-Publisher/Überwachung löschen, EAB-Token sperren, Private-Key-Export und das Abschalten der DB-Verschlüsselung (`KLARTEXT` eintippen). Zugänglicher Dialog (`alertdialog`, Fokusfalle, Escape, Fokus auf „Abbrechen“).
- **GUI – rollenabhängige Anzeige:** Widerrufen-, Export-, Lösch- und Scanner-Bedienelemente werden nur noch bei passender Berechtigung angezeigt (reine Darstellung; durchgesetzt wird im Backend).
- **GUI-Fix:** Ein falsches aktuelles Passwort beim Ändern beendete bisher die Sitzung (jedes 401 wurde als „abgelaufen“ gewertet).

---

## [0.9.4-alpha] – 2026-12-02

### Hinzugefügt (Added)
- **Multi-CRL-URIs & Änderungs-Warnhinweis (`ca_manager.go`, `listeners.go`, `App.tsx`):** Unterstützung mehrerer kommagetrennter globaler CRL/OCSP-Basis-URLs sowie optionaler pro-CA `custom_crl_urls` (`PUT /api/v1/pki/cas/{id}/crl-urls`), Live-Aktualisierung der PKI-Engine und Warnhinweis in der GUI beim Ändern der URLs (bestehende Zertifikate behalten bis zur Erneuerung ihre alte CDP-URI).
- **Root-CA Notfall-Backup & Druckkarte (`App.tsx`):** Nach dem Erstellen einer internen Root-CA erscheint ein geschütztes Backup-Modal mit ID, Slug, CN, Algorithmus, einblendbarer Passphrase, Root-Zertifikat-PEM sowie *In Zwischenablage kopieren* und *Drucken / PDF*.
- **5-Port-Trennung (`:8446` Agent mTLS):** Ausgehendes Agent- & Site-Relay-Polling läuft nun getrennt vom ACME-Port (`:8444`) auf `:8446` (`AUTOCERT_AGENT_LISTEN_ADDR`, `BuildAgentHandler()`).
- **Public-ACME-Proxy auf `:8444` (`acme_handler.go`, `PublicACMEView.tsx`):** `/acme/public/{dnsProviderID}/directory` (mit EAB) ermöglicht Synology DSM oder `win-acme` (Exchange) den Bezug öffentlicher Let's-Encrypt-Zertifikate über die AutoCert DNS-01 Provider.
- **Erweiterte interne Zertifikatsfelder & Profil (`ca_manager.go`, `ad_templates.go`, `App.tsx`):** Neue Felder `san_ips`, `key_algorithm`-Auswahl (`ECDSA-P256/P384`, `RSA-2048/4096`), `san_emails`, optionale Subject-/CMDB-Felder (`subject_org`, `subject_ou`, `subject_country`, `owner`, `notes`) und Profil `tls_server_client` (Server + Client mTLS).
- **6 neue Zielsystem-Connectoren (`appliances_extended.go`):** `paloalto_panos`, `haproxy`, `kemp_loadmaster`, `sophos_sfos`, `synology_dsm` und `f5_bigip`.
- **Globale & pro-Listener IP-ACLs (`config.go`, `listeners.go`, `handlers_system_auth.go`, `App.tsx`):** Live-nachladbare CIDR-Allowlists für alle 5 Listener (`:8443`, `:8444`, `:8445`, `:8446`, `:8080`), standardmässig auf RFC 1918 + Loopback gesetzt, inkl. serverseitigem Self-Lockout-Schutz auf `:8443` (`HTTP 409 Conflict`).

---

## [0.9.3-alpha] – 2026-12-02

### Hinzugefügt (Added)
- **Nativer Windows- & Linux-Betrieb mit Pure-Go SQLite (`internal/store/sqlite.go`, `envfile.go`, `service_windows.go`, `deploy/systemd/autocert.service`):** AutoCert läuft ohne Docker und ohne externen Datenbank-Server mit eingebetteter SQLite-WAL-Datenbank (`data/autocert.db`), automatischem `.env`-Loader, nativem Windows-Dienst (`autocert-server.exe --service install`) und `systemd`-Unit sowie aktualisierter Installationsanleitung (Kapitel 1).
- **Step-by-Step Quickstart-Assistent (`QuickstartModal.tsx`):** Geführter 4-Schritte-Einrichtungsassistent beim ersten Login (und jederzeit über den Topbar-Button *Quickstart*), angepasst an die gewählten Ziele (*Öffentl. SSL*, *Interne PKI*, *Windows AD*, *Rollout & Monitoring*).

### Verbessert (Changed)
- **Aufgeräumte UI-Ansichten:**
  - *Öffentl. SSL / DNS (Seite 1):* Eingerichtete DNS-01 Provider stehen nun prominent ganz oben.
  - *Interne CA:* Klare Aufteilung in 3 Sub-Tabs (*1. CAs & Zertifikat ausstellen*, *2. Root- & Sub-CA einrichten*, *3. Interner ACME (EAB)*).
  - *Sub-CA CSR-Signaturhilfe (`VaultAndCRLView.tsx`):* 3 übersichtliche Karten für **XCA (GUI)**, **OpenSSL / Easy-RSA** und **Microsoft AD CS**.

---

## [0.9.2-alpha] – 2026-12-01

### Hinzugefügt (Added)
- **Automatisierter Hintergrund-Scheduler (`internal/scheduler`, `App.tsx`):** Führt im Hintergrund periodische Live-TLS-Prüfungen (inkl. Incident-Alerting), automatische Zertifikats-Verlängerungen (inkl. Zielsystem-Redeploy) und CRL-Refreshes aus – inkl. Status-Anzeige und *„Scheduler jetzt ausführen“*-Button unter *System & Audit*.
- **Multi-User & Admin-RBAC-Verwaltung (`handlers_users.go`, `UsersAndRBACView.tsx`, `repository.go`):** Benutzer anlegen, aktivieren/deaktivieren, Rollen zuweisen (`GlobalSuperAdmin`, `GlobalAuditor`, `TenantAdmin`, `PKIOperator`, `DeployOperator`, `TenantAuditor`) sowie strikter **Ausschluss-Schutz** (`ErrLastSuperAdmin` / HTTP `409 Conflict`), sodass der letzte aktive `GlobalSuperAdmin` weder gelöscht noch deaktiviert oder herabgestuft werden kann.

### Verbessert (Changed)
- **Kürzere Menübezeichnungen (`App.tsx`):** Prägnante deutsche/englische Navigationspunkte (`Öffentl. SSL / DNS`, `Interne CA`, `Windows AD / GPO`, `Tresor (.pfx) & CRL`, `Rollout & Agenten`, `Monitoring & SSO`, `Firewall-Matrix`, `Mandanten`, `Benutzer & RBAC`, `Konto & MFA`, `System & Audit`).

---

## [0.9.1-alpha] – 2026-12-01

### Hinzugefügt (Added)
- **Modulare PKI-Ein-/Ausschalter & Port-Konfiguration (`handlers_system_auth.go`, `App.tsx`):** Alle 3 PKI-Module (*Öffentl. SSL & DNS-01*, *Interne CA & ACME*, *Windows AD Auto-Enroll*) sind global schaltbar; alle 4 Listener-Ports (`:8443`, `:8444`, `:8080`, `:8445`) sowie Basis-Domain, CRL-URL, Rate-Limit, Bruteforce- und Backup-Parameter sind direkt im GUI konfigurierbar.
- **Microsoft 365 Graph OAuth2 Mailversand (`alerting_sensors.go`, `MonitoringAndSSOView.tsx`):** Moderner OAuth2 Client-Credentials-Mailversand über Entra ID (`Mail.Send`) ohne Basic-Auth-SMTP und ohne externe Go-Bibliotheken.
- **Hypervisor-Konnektoren (`hypervisors.go`, `handlers_targets_agents.go`):** Native REST-API-Templates und Deployment-Konnektoren für **Proxmox VE**, **Proxmox Backup Server**, **VMware vCenter Server** und **VMware ESXi**.
- **3 neue grafische SVG-Erklärungen & XCA-GUI-Hinweis:** Visualisierte Abläufe für *DNS-01 (Direkt-API vs. CNAME-Delegation)*, *2-Tier-PKI-Hierarchie* und *Windows AD Auto-Enrollment (`:8445`)* sowie direkter XCA-/OpenSSL-/Easy-RSA-/AD-CS-Hinweis beim Sub-CA-CSR-Upload.

### Verbessert (Changed)
- **Durchgängige `DE`/`EN`-Übersetzung:** Vervollständigte englische Übersetzungen in allen PKI-, ACME-, Vault-, Target-, Monitoring- und AD-Auto-Enrollment-Ansichten.

---

## [0.9.0-alpha] – 2026-12-01

### Hinzugefügt (Added)
- **Externe Agenten im Firewall-Schema & Matrix (`handlers_firewall.go`, `FirewallMatrixView.tsx`):** Registrierte Agenten und Site-Relays werden inklusive `:8444/TCP (HTTPS/mTLS)` explizit in der Firewall-Matrix und im grafischen SVG-Zonendiagramm dargestellt.
- **Bestätigungspflichtiger Firewall-Hinweis (`App.tsx`):** Persistentes `! Prüfen` / `! Review`-Badge am Menüpunkt *Firewall-Regeln & Schema* sowie Hinweisleiste nach netzwerkrelevanten Änderungen bis zur expliziten Bestätigung.
- **Grafische Agenten-Erklärung (`TargetsAndAgentsView.tsx`):** SVG-Architekturkarte zur Unterscheidung zwischen *Lokalem Server-Agent (`agent_local`)* und *Site-Relay (`site_relay`)*.
- **Erweiterbare DE/EN-Architektur (`web/src/locales/`, `docs/en/`, `CHANGELOG.en.md`, `GET /api/v1/system/docs?lang=...`):** Durchgängige Zweisprachigkeit inkl. Handbuch-Kapiteln (sauber nummeriert `1.`–`6.`) und englischem Changelog.

### Geändert (Changed)
- **Selbsterklärende Menüs & neutrale DNS-01-Benennung:** Klarere Menübezeichnungen (*Öffentl. SSL & DNS-01*, *Interne CA & Zertifikate*, *Zertifikatsspeicher (.pfx) & Sperrlisten*, *Server-Rollout & Agenten*, *Firewall-Regeln & Schema*), Ersetzung persönlicher Domain-Beispiele durch `example.com` sowie erweiterte Anleitungen zu CNAME-Delegation und Offline-Root-CAs (XCA, OpenSSL, Easy-RSA, AD CS).

---

## [0.8.3-alpha] – 2026-12-01

### Behoben (Fixed)
- **Durchgängige DE/EN-Übersetzung:** Dashboard, Mandanten, Konto/MFA, System/Audit, Hilfe-Modal, Firewall-Matrix, Windows-CA/AD-GPO sowie die Unter-Reiter der übrigen Module reagieren nun konsistent auf den `DE`/`EN`-Umschalter.

---

## [0.8.2-alpha] – 2026-12-01

### Hinzugefügt (Added)
- **Automatischer Firewall-Regel-Hinweis im WebGUI:** Bei Änderungen an Zielsystemen, Agenten, DNS-01-Providern, ACME-Accounts, CRL-Publishern, TLS-Endpunkten, Alarmkanälen, SSO oder dem `:8445` Windows-CA-Modul erscheint ein Hinweis-Banner mit 1-Klick-Sprung in die Firewall-Matrix.

### Behoben (Fixed)
- **Dynamische Versionsanzeige unten links:** Die Sidebar-Statusbox zeigt nun immer die tatsächliche Server-Version (`sys.version`) statt eines statischen Wertes.
- **Persistente & zuverlässigere Sprachumschaltung (DE/EN):** Die gewählte Sprache (`autocert_lang` in `localStorage`) bleibt über Refreshes erhalten und übersetzt Topbar, Sidebar, Dashboard und Hinweise durchgängig.

---

## [0.8.1-alpha] – 2026-12-01

### Behoben (Fixed)
- **Light/Dark-Mode Persistenz:** Die gewählte Darstellungsart (`autocert_theme` in `localStorage`) bleibt nun über Browser-Refreshes (`F5` / `Strg+F5`) hinweg erhalten.
- **Formatierte In-App Hilfe & Changelog (`HelpAndChangelogModal.tsx`, `internal/docs/embed.go`):** Vollständiger Markdown-Renderer (Überschriften, Tabellen, Code-Blöcke, Listen, Hervorhebungen) statt Rohtext; interne Planungsdokumente (`00-design-interview.md`, `01-implementierungsplan.md`) wurden aus dem Hilfe-Menü entfernt.

---

## [0.8.0-alpha] – 2026-12-01

### Hinzugefügt (Added)
- **Modulares Windows-CA / Active Directory Auto-Enrollment auf eigenem 4. Listener-Port (`:8445` HTTPS):**
  - Isolierter 4. `http.Server` (`AUTOCERT_WINCA_LISTEN_ADDR`, Standard `:8445`) getrennt von Admin (`:8443`), ACME/Agent (`:8444`) und CRL/OCSP (`:8080`).
  - **Globaler Modul-Schalter (`AUTOCERT_WINCA_ENABLED`, Standard `false` + Live-Toggle über `POST /api/v1/system/modules`):** Schaltet das Modul jederzeit ohne Container-Neustart ein oder aus (`HTTP 503` bei deaktiviertem Modul) und aktualisiert dynamisch die Firewall-Matrix.
- **Nativer Microsoft CEP/CES SOAP-Endpunkt (`internal/acmeserver/cep_ces.go`):**
  - `POST /ADPolicyProvider_CEP_UsernamePassword/service.svc/CEP` (**MS-XCEP `GetPolicies`**) und `POST /ADPolicyProvider_CES_UsernamePassword/service.svc/CES` (**MS-WSTEP `RequestSecurityToken`**) mit WS-Security `UsernameToken`, AD-LDAPS- oder Provisioner-Authentifizierung bzw. mTLS.
- **Microsoft Strong Certificate Mapping & GPO-Deployment (`internal/pki/ad_templates.go`, `ADAutoEnrollmentView.tsx`):**
  - Einbettung der Windows `objectSid` Extension (`OID 1.3.6.1.4.1.311.25.2`, KB5014754) sowie Unterstützung der AD-Vorlagen `AutoCert-Computer`, `AutoCert-User` (ClientAuth + S/MIME + EFS) und `AutoCert-DomainController` (LDAPS + KDC).
  - 1-Klick-Download von `Deploy-AutoCertGPO.ps1` (`GET /api/v1/ad/enrollment/gpo-script`) inkl. Publikation in `NTAuthCertificates` & `RootCA` im Active Directory.

---

## [0.7.0-alpha] – 2026-12-01

### Hinzugefügt (Added)
- **Grafische Firewall- & Netzwerk-Matrix (`FirewallMatrixView.tsx` & `GET /api/v1/network/firewall-rules`):**
  - Interaktives SVG-Zonen-Diagramm und dynamische Regeltabelle für alle eingehenden Ports (`:8443`, `:8444`, `:8080`, modular `:8445`) sowie alle ausgehenden Verbindungen (Public ACME CAs, CH/DACH DNS-01 APIs, konfigurierte Zielsysteme, Site-Relays, Monitoring-Endpunkte, Alert-Kanäle & SSO).
  - 1-Klick-Export als `autocert-firewall-rules.csv` für Firewall-Anträge.
- **In-App Hilfe & Changelog (`HelpAndChangelogModal.tsx`, `internal/docs/embed.go` & `GET /api/v1/system/docs`):**
  - `CHANGELOG.md` und alle deutschen Handbuch-Kapitel (`00`–`07`) sind per `go:embed` fest ins Server-Binary eingebettet und über den Button **`Hilfe & Changelog`** oben rechts im WebGUI durchsuchbar abrufbar.

### Geändert (Changed)
- **Aufgeräumte WebGUI-Navigation (`App.tsx`):** Gruppierung der Sidebar in vier klare Bereiche (*Übersicht*, *Zertifikate & PKI*, *Infrastruktur & Netz*, *System*).

---

## [0.6.0-alpha] – 2026-12-01

### Hinzugefügt (Added)
- **Dauerhafte Live-TLS-Endpunkt-Überwachung & Incidents (`MonitoringAndSSOView.tsx`, `/api/v1/monitoring/endpoints`):**
  - Speichern, sofortiges Prüfen und erneutes Validieren beliebiger HTTPS-, LDAPS-, SMTP/STARTTLS-, IMAPS- und RDP-TLS-Endpunkte inkl. Soll-Zertifikat-Thumbprint-Abgleich.
  - Automatische Incident-Erstellung und Selbstheilungs-Auflösung (`incident.created` / `incident.resolved`) sowie manuelles Schliessen in der WebGUI.
- **Konfigurations-UI für Alarmkanäle (`/api/v1/monitoring/alerts/config`, `/api/v1/monitoring/alerts/test`):**
  - Geführte Verwaltung von **Microsoft Teams Adaptive Cards**, **PSA-/Ticketsystem-Webhooks** (inkl. HMAC-SHA256-Signatur) und **SMTP/M365-Alarmen** direkt pro Mandant inkl. 1-Klick-Testalarm.
- **Active Directory (LDAPS) & Microsoft Entra ID (OIDC/PKCE) UI (`/api/v1/auth/sso/config`, `/api/v1/auth/sso/test-ad`):**
  - Konfigurationsmasken für AD LDAPS (Port 636 inkl. direktem Live-Bind-Test) und Microsoft Entra ID OIDC mit PKCE S256 für `GlobalSuperAdmin`.

---

## [0.5.0-alpha] – 2026-12-01

### Hinzugefügt (Added)
- **Geführter Zielsystem-Assistent (`TargetsAndAgentsView.tsx` & `GET /api/v1/targets/templates`):** Typspezifische Konfigurationsmasken ohne Roh-JSON für alle 14 Zielsystem-Konnektoren in drei Kategorien:
  - *Firewalls & ADC:* Fortinet FortiGate (REST API v2), FortiMail, FortiPAM, Citrix NetScaler / ADC (NITRO API).
  - *Web & Cloud:* NGINX (SSH inkl. `nginx -t` & Rollback), Apache HTTPD (SSH), Windows WinRM JEA, Azure Key Vault / Signierter Cloud-Webhook.
  - *Windows/Linux-Agent (Tier-0/1):* Windows Domain Controller (LDAPS + KDC RootDSE), Microsoft Exchange (SMTP/IIS/IMAP), Windows NPS (RADIUS 802.1X), Microsoft RDS / Terminalserver, Microsoft IIS SNI-Binding sowie lokale Linux-Dienste.
- **Zertifikatszuweisung & 1-Klick-Rollout (`PUT /api/v1/targets/{id}/assign`, `DELETE /api/v1/targets/{id}`):** Nachträgliche Zuweisung ausgestellter oder importierter Zertifikate pro Zielsystem inkl. direkter Ausrollung (`direct`), Ausführung über Site-Relay (`site_relay`) oder lokalem Agent (`agent_local`).
- **1-Klick Agent-Onboarding & Binary-Download (`GET /api/v1/agents/releases/{file}`, `POST /api/v1/agents`):** Direkter Download der im Container gebauten `autocert-agent-windows-amd64.exe` und `autocert-agent-linux-amd64` Binaries aus der WebGUI, optionale Sofort-Ausstellung eines mTLS-Client-Zertifikats (`agent.crt`, `agent.key`, `ca.crt`) sowie fertige PowerShell-/Linux-Startbefehle.
- **Agent-Heartbeat & Online-Status:** Automatische Aktualisierung von `last_seen_at`, `version` und `os_arch` beim Polling auf Port `8444`.

---

## [0.4.0-alpha] – 2026-12-01

### Hinzugefügt (Added)
- **Zertifikats-Tresor (`VaultAndCRLView.tsx` & `/api/v1/certificates/{id}`):** Durchsuchbare Gesamtübersicht aller öffentlichen, internen und importierten Zertifikate inkl. Detail-Modal für Seriennummer, SANs sowie SHA-256- und SHA-1-Thumbprints.
- **Auditierter PKCS#12 (`.pfx`) & PEM-Export (`internal/pki/pkcs12_bundle.go`):** Export ausgestellter Zertifikate als `.crt`, `fullchain.pem`, `bundle.pem` oder passwortgeschützte **`.pfx`-Datei** (`software.sslmate.com/src/go-pkcs12`). Jeder Private-Key-/PFX-Export ist RBAC-geschützt und erzeugt zwingend einen `cert.private_key_exported`-Eintrag in der SHA-256-Audit-Hashkette.
- **Zertifikats-Import (`POST /api/v1/certificates/import`):** Datei-Upload bestehender `.pfx`/`.p12`-Archive oder Einfügen von PEM-Zertifikaten inkl. kryptografischer Schlüssel-Paar-Prüfung.
- **Externe Sub-CA-Aktivierung (`POST /api/v1/pki/cas/{id}/activate`):** Import signierter Sub-CA-Zertifikate aus Microsoft AD CS oder einer bestehenden Offline-Root-CA im WebGUI.
- **Geführtes CRL-Publisher-Center im WebGUI:** Konfigurationsmasken (ohne Roh-JSON) und Sofort-Übertragung (`Jetzt übertragen`) für alle fünf Sperrlisten-Kanäle (`smb_share`, `ad_ldap_cdp`, `sftp_scp`, `s3_blob`, `webhook_rest`).
- **EAB-Token-Verwaltung:** Übersicht und sofortige Sperrmöglichkeit (`DELETE /api/v1/acme/eab/{id}`) für interne ACME-Provisioner.
- **Compliance & Dokumentation:** Einführung von `CHANGELOG.md`, maschinenlesbarer CycloneDX-1.5-SBOM (`SBOM.cdx.json`) sowie `docs/07-sbom-und-komponentenverzeichnis.md`.

### Behoben (Fixed)
- **Lesbarkeit & Kontrast von Hinweisboxen:** Überarbeitung aller orangen/gelben (`amber`) Hinweis-, Status- und CNAME-Boxen für hohen Kontrast sowohl im Light- als auch im Dark-Mode.

---

## [0.3.0-alpha] – 2026-12-01

### Hinzugefügt (Added)
- **Schweizer (CH) DNS-01 Treiber & Provider-Vorlagen (`internal/acmeclient/provider_catalog.go`):**
  - Native Go REST-API-Integration für **Infomaniak DNS v2 (CH)** und **Exoscale Cloud DNS v2 (CH – Zürich `ch-dk-2` / Genf `ch-gva-2` mit `EXO2-HMAC-SHA256`)**.
  - Geführte Schweizer CNAME-Delegations-Vorlagen inkl. Control-Panel-Anleitungen für **Hostpoint**, **cyon (`my.cyon.ch`)**, **Metanet**, **Hoststar** und **Swisscom / SWITCH**.
  - Erweiterung der DACH-Direkt-APIs um **IONOS DNS v1** und **netcup CCP API** (ergänzend zu Cloudflare, Microsoft Azure DNS, Hetzner, PowerDNS/Infoblox, Windows/BIND RFC 2136 TSIG & Webhook).
- **Interaktiver CNAME-Delegations-Rechner & Live-DNS-Prüfer (`POST /api/v1/dns-providers/check-cname`):** Berechnet den exakten `_acme-challenge`-CNAME-Record und prüft ihn live im öffentlichen DNS.
- **Öffentliche ACME-Verwaltung im WebGUI (`PublicACMEView.tsx`):** 1-Klick-Vorlagen für Let's Encrypt Staging/Production, ZeroSSL, Google Trust Services und kommerzielle CAs mit EAB (SwissSign, Sectigo, DigiCert) sowie Wildcard-/FQDN-Bestellmaske.

---

## [0.2.0-alpha] – 2026-12-01

### Hinzugefügt (Added)
- **Komplettes WebGUI-Redesign (`web/`):** Neubau mit **React 19, TypeScript, Vite, Tailwind CSS v4 und Lucide Icons** im Multi-Stage-Docker-Build (statisch via `embed.FS` in `autocert-server` eingebettet, kein Node.js im Laufzeit-Container).
- **Dauerhafte Persistenz:** Transaktionale Speicherung aller Mandanten, CAs, Zertifikate, Benutzer und der kanonischen SHA-256-Audit-Hashkette.
- **Ein- und ausschaltbare Datenbank-Feldverschlüsselung (`AUTOCERT_DB_ENCRYPTION_ENABLED` & `POST /api/v1/system/encryption`):** Wahlweiser Betrieb mit `AES-256-GCM` Envelope Encryption (`v=1`) oder lesbarem Klartext (`v=0`) inklusive verlustfreier Live-Migration im laufenden Betrieb.
- **Konto- & TOTP-MFA-Assistent:** Passwortwechsel (`Argon2id`) sowie Einrichtung der Zwei-Faktor-Authentifizierung mit direkt im Browser gerendertem QR-Code für Bitwarden / Microsoft Authenticator.
- **Zentrale Alpha-Versionierung (`internal/version/version.go`):** Einheitliche Versionsausgabe `< 1.0` über Server, CLI, Agent, Healthcheck und UI.

### Behoben (Fixed)
- **JSON-`null`-Listen behoben:** Alle leeren Listen im Backend geben garantiert `[]` statt `null` zurück.
- **Session-Guard & Fehler-Toasts:** Automatischer Login-Redirect bei abgelaufenen Sitzungen (`HTTP 401`) und klare Erfolgs-/Fehler-Benachrichtigungen bei jeder Aktion.

---

## [0.1.0-alpha] – 2026-11-30

### Hinzugefügt (Added)
- Initiale Gesamtarchitektur inkl. Design-Interview (`docs/00-design-interview.md`) und Implementierungsplan (`docs/01-implementierungsplan.md`).
- Physische **3-Port-Listener-Trennung** (`:8443` Admin HTTPS + IP-Allowlist, `:8444` Interner RFC-8555 ACME & Agent mTLS, `:8080` Read-Only HTTP RFC-5280 CRL & RFC-6960 OCSP).
- Zweistufige interne PKI (Root-CA mit Offline-Passphrase-Sperre + Issuing Sub-CA + externe CSR-Sub-CA), SHA-256 Audit-Hashkette mit Syslog/CEF-Export, `autocert-cli` und `autocert-agent` (Windows DC LDAPS/RootDSE, Exchange, NPS, RDS, IIS, Linux, Site-Relay & Ed25519 Auto-Updater) sowie Push-Konnektoren für FortiGate, FortiMail, FortiPAM, Citrix NetScaler NITRO, NGINX/Apache, WinRM-JEA und Cloud.
