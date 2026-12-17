export default {
  dns01ProviderSaved: 'DNS-01 Provider "{provName}" gespeichert.',
  deleteDnsProvider: "DNS-Provider löschen?",
  removedPublicCertificatesUsing:
    "„{name}“ wird entfernt. Öffentliche Zertifikate, die diesen Provider für DNS-01 nutzen, können nicht mehr erneuert werden.",
  dnsProviderDeleted: "DNS-Provider gelöscht.",
  publicAcmeAccountCreated: "ACME-Konto inkl. ECDSA-P-256-Schlüssel angelegt.",
  deleteAcmeAccount: "ACME-Konto löschen?",
  removedAccountKeyLost:
    "„{name}“ wird bei der CA deaktiviert und entfernt. Der Kontoschlüssel ist danach unwiederbringlich verloren; bestehende Zertifikate können damit nicht mehr widerrufen werden.",
  acmeAccountRemoved: "ACME-Konto bei der CA deaktiviert und entfernt.",
  acmeAccountRemovedNotDeactivated: "ACME-Konto entfernt, aber die CA war nicht erreichbar – das Konto ist dort noch aktiv. Details im Audit-Log.",
  publicCertificateIssuedSuccessfully:
    "Öffentliches Zertifikat erfolgreich per DNS-01 ausgestellt!",
  n100OutboundOnlyInbound:
    "Let's Encrypt & Co. per DNS-01 – auch Wildcards, ohne eingehende Ports.",
  dns01ProvidersTemplates: "DNS-Provider",
  publicCasAccounts: "ACME-Konten",
  orderWildcardFqdn: "Zertifikat bestellen",
  configuredDns01Providers: "Eingerichtete DNS-01 Provider",
  addNewDnsProvider: "Neuen DNS-Provider einrichten",
  dns01ProviderConfigured:
    "Noch kein DNS-01 Provider in diesem Mandanten hinterlegt. Wähle unten einen Provider aus.",
  driver: "Treiber",
  cnameAliasZone: "CNAME-Alias-Zone",
  publicAcmeProxySynology: "Public-ACME-Proxy (Synology/Exchange)",
  dbProtection: "DB-Schutz",
  directMode: "Direktmodus",
  europeanRegionalDnsProviders: "Europäische & DACH DNS-Provider",
  directApi: "Direkt-API",
  cnameDelegation: "CNAME-Delegation",
  globalDns01Apis: "Globale DNS-01 APIs",
  cnameDelegationWizard: "CNAME-Delegations-Assistent",
  guideFor: "Anleitung für",
  displayNameAutocert: "Anzeigename in AutoCert *",
  eG: "z. B.",
  isolatedCnameChallengeZone: "Isolierte CNAME-Challenge-Zone",
  optional: "(optional)",
  saveDns01Provider: "DNS-01 Provider speichern",
  howSecureCnameDelegation:
    "So funktioniert die sichere CNAME-Kopplung für {name}:",
  n1ConfigureApiCapable:
    "1. Lege einmalig einen API-fähigen Challenge-Provider an (z. B. Infomaniak, Hetzner, Cloudflare) und trage deine Challenge-Zone (z. B. acme-auth.example.com) ins Feld Isolierte CNAME-Challenge-Zone ein.",
  n2CalculateVerifyExact:
    "2. Berechne und prüfe unten im Live-CNAME-Rechner den exakten CNAME-Eintrag für deine Domain bei {name}.",
  interactiveCnameDelegationCalculator:
    "Interaktiver CNAME-Delegations-Rechner & Live-DNS-Prüfer",
  calculatesExactDnsRecord:
    "Berechnet den exakten DNS-Eintrag für Hostpoint, cyon, Metanet, Hoststar oder beliebige Hauptzonen und prüft ihn live im öffentlichen DNS.",
  checkDnsCnameLive: "DNS / CNAME jetzt live prüfen",
  targetDomainEG: "Zieldomain (z. B. app.example.org)",
  apiDrivenChallengeZone:
    "Deine API-gesteuerte Challenge-Zone (leer = Direktmodus)",
  currentlyObservedDns: "Aktuell im DNS beobachtet:",
  howDoesDns01: "Wie funktioniert DNS-01? (Direkt-API vs. CNAME-Delegation)",
  inboundPort80443: "Kein Port 80/443 eingehend nötig",
  outbound443Https: "Ausgehend :443 HTTPS",
  setTxtChallengeVia: "TXT-Challenge via API setzen",
  acmeCaVerifiesTxt: "ACME CA prüft TXT-Record",
  receiveWildcardCertificate: "Wildcard-Cert empfangen",
  pathDirectApiCloudflare: "Weg A: Direkt-API (Cloudflare, Route53, Hetzner…)",
  pathBCnameDelegation: "Weg B: CNAME-Delegation (DNS-Provider ohne API)",
  acmeExampleComAutocert: "↳ acme.example.com (AutoCert API-Zone)",
  queriesPublicDns: "Fragt öffentliches DNS ab,",
  followsCnameAutomatically: "folgt CNAME automatisch.",
  worksInternalOnlyServers: "Funktioniert auch für Intranet-Server",
  createPublicCaAccount: "ACME-Konto anlegen",
  autocertAutomaticallyGeneratesDedicated:
    "AutoCert erzeugt automatisch einen eigenen Kontoschlüssel (ECDSA P-256) und speichert ihn verschlüsselt im Mandanten.",
  selectCaTemplate: "CA-Vorlage wählen",
  letSEncryptStaging: "Let's Encrypt – Staging (Empfohlen zum Testen)",
  letSEncryptProduction: "Let's Encrypt – Production (Kostenlos)",
  zerosslEab: "ZeroSSL (mit EAB)",
  googleTrustServicesEab: "Google Trust Services (mit EAB)",
  customCommercialCaSwisssign:
    "Eigene / Kommerzielle CA (SwissSign, Sectigo, DigiCert)",
  acmeDirectoryUrl: "ACME Directory URL *",
  contactEMailCa: "Kontakt-E-Mail (für Ablaufwarnungen der CA) *",
  createCaAccount: "ACME-Konto erstellen",
  storedAcmeAccountsTitle: "Hinterlegte ACME-Konten",
  publicCaAccountYet: "Noch kein ACME-Konto vorhanden.",
  requestPublicFqdnWildcard:
    "Öffentliches FQDN- oder Wildcard-Zertifikat per DNS-01 anfordern",
  automaticallySets: "Setzt vollautomatisch den",
  txtRecordSelectedDns:
    "TXT-Record beim gewählten DNS-Provider (bzw. in deiner isolierten CNAME-Challenge-Zone), wartet auf die Propagation, bezieht das Zertifikat ausgehend auf Port 443 und räumt den TXT-Record wieder auf.",
  publicCaAccount: "ACME-Konto *",
  dns01ApiProvider: "DNS-01 API-Provider *",
  internalName: "Interne Bezeichnung *",
  eGWildcardCompany: "z. B. Wildcard Firma.ch",
  keyAlgorithm: "Schlüsselalgorithmus",
  ecdsaP256Modern: "ECDSA P-256 (Modern & schnell)",
  rsa4096MaximumCompatibility: "RSA 4096 (Maximale Kompatibilität)",
  mainDomainWildcardCommon: "Hauptdomain / Wildcard (Common Name, z. B.",
  or: "oder",
  additionalSanDomains: "Weitere SAN-Domains",
  optionalCommaSeparatedE: "(optional, kommagetrennt, z. B. firma.ch)",
  orderCnPlaceholder: "*.firma.ch oder mail.firma.ch",
  orderSanPlaceholder: "firma.ch, vpn.firma.ch",
  runningAcmeDns01: "Führe ACME DNS-01 Validierung durch...",
  obtainCertificateNowVia: "Zertifikat jetzt ausgehend per DNS-01 beziehen",
  issuedNextStep:
    "Zertifikat für {cn} ausgestellt. Nächster Schritt: an ein Zielsystem verteilen.",
  deployNow: "Jetzt verteilen",
  dnsCheck: "DNS prüfen (CAA, DNSSEC, Nameserver)",
  dnsChecking: "Prüfe DNS …",
  dnsStatusOk: "In Ordnung",
  dnsStatusWarn: "Hinweis",
  dnsStatusFail: "Problem",
  dnsCaaAllowed: "CAA bei {name} erlaubt {issuer} ({tag}).",
  dnsCaaForbidden:
    "CAA bei {name} verbietet {issuer} – die Bestellung würde scheitern. Erlaubt sind: {values}. Ergänze einen {tag}-Eintrag für {issuer} oder wähle eine andere CA.",
  dnsCaaMethod:
    "CAA bei {name} erlaubt nur die Prüfmethoden {methods}, AutoCert nutzt dns-01. Ergänze validationmethods=dns-01.",
  dnsCaaCritical:
    "CAA bei {name} enthält das unbekannte kritische Merkmal „{tag}“ – keine CA darf dann ausstellen.",
  dnsCaaNone:
    "Kein CAA-Eintrag für {name}: jede CA darf Zertifikate ausstellen. Empfohlen – nur deine CA und nur per DNS-01 erlauben:",
  dnsCaaIssuerUnknown:
    "CAA bei {name} erlaubt: {values}. Die CAA-Kennung dieser CA ist unbekannt – prüfe selbst, ob sie dabei ist.",
  dnsLookupFailed: "DNS-Abfrage für {name} fehlgeschlagen: {error}",
  dnsDnssecOk:
    "DNSSEC: Antworten für {name} sind signiert und wurden vom Resolver geprüft.",
  dnsDnssecNone:
    "DNSSEC: Antworten für {name} sind nicht validiert (Zone unsigniert oder Resolver prüft nicht). Mit DNSSEC lassen sich CAA- und Challenge-Einträge nicht fälschen.",
  dnsDnssecServfail:
    "DNSSEC-Fehler (SERVFAIL) für {name}: Der Resolver konnte die Signatur nicht validieren – öffentliche CAs werden die Ausstellung ablehnen.",
  dnsNsOk:
    "Alle {count} Nameserver von {zone} liefern dieselbe Seriennummer ({serials}).",
  dnsNsMismatch:
    "Nameserver von {zone} sind nicht synchron ({serials}) {servers} – Challenge-Einträge kommen dann verzögert an.",
  dnsNsUnreachable:
    "Nameserver von {zone} nicht erreichbar: {servers}. Ausgehendes DNS (Port 53) vom AutoCert-Server prüfen.",
  stepDirectory: "CA-Verzeichnis geladen ({url})",
  stepCaaOk: "CAA erlaubt die Ausstellung durch {issuer}",
  stepCnameOk: "CNAME-Delegation auf {alias} vorhanden",
  stepAccount: "ACME-Konto bereit ({email})",
  stepOrderCreated: "Order angelegt für {names}",
  stepTxtSet: "TXT-Eintrag gesetzt: {record}",
  stepPropagationWait:
    "Warte, bis die autoritativen Nameserver den TXT liefern ({servers}, höchstens {timeout} s)",
  stepPersistFound: "Dauerhafter Eintrag {record} vorhanden – dns-persist-01 ohne neuen TXT-Eintrag",
  stepPersistHint: "Die CA bietet dns-persist-01: Setze einmalig {record} TXT \"{value}\", dann braucht {name} keine TXT-Einträge pro Bestellung mehr",
  stepPropagationOk: "TXT auf allen autoritativen Nameservern sichtbar",
  stepChallengeTriggered: "Challenge für {name} bei der CA ausgelöst",
  stepValidating: "Die CA prüft den TXT-Eintrag …",
  stepValidated: "Die CA hat alle Namen bestätigt",
  stepFinalized: "Zertifikatsantrag (CSR) übermittelt",
  stepIssued:
    "Zertifikat ausgestellt (Seriennummer {serial}, gültig bis {not_after})",
  stepCleanup: "TXT-Einträge wieder entfernt ({count})",
  jobRunning: "läuft …",
  jobOk: "erfolgreich",
  jobFailed: "fehlgeschlagen",
  jobHistoryOrders: "Letzte Bestellungen",
  jobHistoryTests: "Letzte DNS-Tests",
  jobHistoryEmpty: "Noch keine Vorgänge seit dem letzten Neustart des Servers.",
  jobLogTitle: "Verlauf: {subject}",
  providerUpdated: "DNS-Provider „{name}“ gespeichert",
  providerToolsTitle: "{name}: bearbeiten und testen",
  providerEditTest: "{name} bearbeiten und testen",
  aliasHint: "Nur bei CNAME-Delegation ausfüllen, sonst leer lassen.",
  propagationSeconds: "Propagationszeit (Sekunden)",
  dnsTestHint:
    "Der Test setzt einen TXT-Eintrag über diesen Provider, wartet, bis alle autoritativen Nameserver ihn liefern, und löscht ihn wieder – ohne Let's Encrypt, ohne Rate-Limits.",
  dnsTestDomain: "Domain für den Test",
  dnsTestRun: "DNS-01 testen",
  toolsClose: "Schliessen",
  toolsSave: "Speichern",
  orderPrereq:
    "Zum Bestellen brauchst du ein ACME-Konto bei einer öffentlichen CA und einen DNS-Provider mit API-Zugang. Es fehlt noch:",
  helpStaging:
    "Testumgebung von Let's Encrypt: hohe Ratenlimits, aber die Zertifikate sind nicht vertrauenswürdig. Ideal, um DNS-Provider und Abläufe auszuprobieren.",
  helpProduction:
    "Echte, vertrauenswürdige Zertifikate. Let's Encrypt begrenzt u. a. auf 50 Zertifikate pro Domain und Woche – zuerst mit Staging testen.",
  helpEab:
    "Diese CA verlangt External Account Binding (EAB): Key-ID und HMAC-Schlüssel stammen aus deinem Konto bei der CA (ZeroSSL: Dashboard › Developer; Google: gcloud publicca external-account-keys create).",
  preferredChainLabel: "Bevorzugte Kette (optional)",
  preferredChainHelp:
    "Common Name des Ausstellers des obersten Zertifikats, z. B. „ISRG Root X1“. Bietet die CA eine passende alternative Kette an, wird diese gespeichert; sonst die Standardkette.",
  preferredChainShown: "Kette: {name}",
  dnsCaaAccountUri:
    "CAA bei {name} beschränkt auf ein anderes ACME-Konto ({account}) – Bestellung über dieses Konto würde fehlschlagen.",
  acmeProfileLabel: "ACME-Zertifikatsprofil (CA Meta)",
  acmeProfileDefault: "Standardprofil der CA",
  allowedDomainsCol: "Erlaubte Domains",
  allDomainsAllowed: "Alle Domains erlaubt",
  allowedDomainsLabel: "Erlaubte Domains für DNS-01 (kommagetrennt)",
  allowedDomainsHint:
    "Optional: schränkt Bestellungen und Proxy-Requests über diesen DNS-Provider auf bestimmte Domains/Wildcards ein.",
} as const;
