export default {
  stepOf: "Schritt {n} von {total}",
  steps: "Schritte",
  done: "erledigt",
  back: "Zurück",
  next: "Weiter",
  skip: "Überspringen",
  finish: "Fertig",
  toDashboard: "Zum Dashboard",
  openPage: "{page} öffnen",
  crlBaseLabel: "Öffentliche Basis-URL für CRL, OCSP und CA-Zertifikate",
  crlBaseSave: "Speichern",
  crlBaseLocalhost:
    "localhost ist nur vom Server selbst erreichbar. Clients könnten Sperrlisten dann nicht prüfen.",
  crlBaseAskSuperadmin:
    "Die Grundeinrichtung kann nur ein Superadmin vornehmen. Bitte ihn, diese Schritte zu erledigen.",
  helpAccount:
    "Ein ACME-Konto bei der öffentlichen CA (z. B. Let's Encrypt). Für den Start reicht eine E-Mail-Adresse; mit Staging testest du ohne Rate-Limits.",
  helpDns:
    "AutoCert beweist die Domain-Kontrolle per DNS-01: Es legt kurz einen TXT-Eintrag an. Wähle deinen DNS-Anbieter und hinterlege einen API-Schlüssel mit möglichst wenig Rechten. Mit einer Challenge-Alias-Domain (CNAME) braucht der Schlüssel keinen Zugriff auf die Hauptzone.",
  helpOrder:
    "Bestelle das erste Zertifikat, gerne auch als Wildcard (*.firma.ch). AutoCert erneuert es danach automatisch.",
  helpDeploy:
    "Verteilziele (Firewalls, Webserver, Windows-Server …) bekommen erneuerte Zertifikate automatisch. Ziele ohne Direktzugriff erreichst du über den Agenten.",
  helpCrlBase:
    "Diese URL schreibt AutoCert in jedes Zertifikat (Sperrliste, OCSP, CA-Zertifikat). Sie muss für alle Clients erreichbar sein, z. B. http://pki.firma.ch:8080. Spätere Änderungen gelten nur für neue Zertifikate.",
  helpRoot:
    "Die Root-CA ist der Vertrauensanker. Ihr Schlüssel ist mit einer Passphrase gesperrt und wird nur zum Signieren von Sub-CAs gebraucht. Bewahre die angezeigte Notfallkarte sicher auf.",
  helpSubCa:
    "Die Sub-CA (Issuing CA) stellt die eigentlichen Zertifikate aus. Optional schränken Namensbeschränkungen sie auf deine Domains ein. Mehrere Sub-CAs (z. B. pro Standort oder Zweck) sind möglich.",
  helpClientAccess:
    "Damit Server sich selbst Zertifikate holen (certbot, win-acme, Synology …), gib die ACME-URL der Sub-CA frei: entweder mit EAB-Token oder ohne Token für bestimmte Domains und Netze.",
  helpTestCert:
    "Stelle ein Testzertifikat direkt aus und prüfe es im Browser oder mit openssl. Unter Zertifikate siehst du danach alle Details und die Prüfungen.",
  helpMfa:
    "Schütze dein Konto mit einem zweiten Faktor (Authenticator-App). Bei Microsoft-Anmeldung übernimmt Entra ID die MFA.",
  helpAlerting:
    "Lege fest, wohin AutoCert Alarme schickt (Teams, E-Mail oder Ticketsystem). Fülle einen Kanal aus und sende einen Test – erst dann weisst du, dass Alarme ankommen.",
  settingsSaved: "Gespeichert.",
  addressLabel: "DNS-Name des AutoCert-Servers",
  addressHint:
    "Unter diesem Namen erreichen Clients, Agents und ACME-Clients den Server. Er steht in allen ACME-, EAB- und Agent-URLs. Nach dem Speichern AutoCert neu starten: Das selbst erzeugte TLS-Zertifikat wird dann für diesen Namen neu erstellt.",
  addressPlaceholder: "autocert.firma.ch",
  addressLocalhost:
    "Der Server läuft noch unter „localhost“. URLs für ACME, EAB und Agents funktionieren so nur auf dem Server selbst.",
  modulesLegend: "Welche Zertifikatsquellen brauchst du?",
  moduleInternalHint:
    "Eigene Root- und Sub-CA, interner ACME-Server, CRL und OCSP – für Geräte und Dienste im eigenen Netz.",
  modulePublicHint:
    "Let's Encrypt & Co. über DNS-01 – für öffentlich vertrauenswürdige Zertifikate.",
  modulesGuard:
    "Ein Modul lässt sich nur ausschalten, solange es keine gültigen Zertifikate ausgestellt hat. Ausgeschaltete Module erscheinen nicht im Schnellstart.",
  helpAddress:
    "Zuerst der Name, unter dem AutoCert erreichbar ist – sonst stünde in jeder ACME- und EAB-URL „localhost“. Der Name muss im DNS auf diesen Server zeigen.",
  helpModules:
    "Schalte aus, was du nicht brauchst. Du kannst das später unter System › Grundeinstellungen ändern.",
  skipped: "übersprungen",
  resume: "Wieder aufnehmen",
  addressLocalhostTitle: "Server-Adresse ist noch localhost",
} as const;
