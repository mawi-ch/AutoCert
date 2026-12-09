export default {
  rootCaCreatedSealed: "Root-CA erstellt & Offline-at-Rest versiegelt.",
  externalSubCaCsr:
    "Externer Sub-CA CSR generiert (bereit für AD CS / Root-CA).",
  issuingSubCaActivated:
    "Ausstellende Sub-CA „{common_name}“ in Betrieb genommen.",
  certificateSignedStoredSuccessfully:
    "Zertifikat erfolgreich signiert und gespeichert.",
  acmeEabProvisionerToken: "ACME EAB-Provisioner-Token erstellt.",
  n2TierPkiManagement:
    "Root- und Sub-CA verwalten, interne Zertifikate ausstellen, Sperrlisten veröffentlichen.",
  casIssueCert: "CAs & Zertifikat ausstellen",
  n2TierPkiArchitecture:
    "2-Tier PKI-Architektur (Offline-Root → Sub-CA → Endgeräte)",
  supportsInternalRootCa: "Unterstützt interne Root-CA, XCA, OpenSSL & AD CS",
  n1RootCaOffline: "1. Root-CA (Offline / Air-Gapped)",
  autocertRootArgon2idLocked: "AutoCert-Root (passphrasegeschützt)",
  externalXcaOpensslEasy: "Oder extern: XCA, OpenSSL, Easy-RSA, AD CS",
  signsSubCasOnly: "Signiert nur Sub-CAs (PathLen: 0)",
  n2IssuingSubCa: "2. Ausstellende Sub-CA (AutoCert)",
  issuesTlsClientVpn: "Stellt TLS, Client, VPN & AD Certs aus",
  internalAcmeServer8444: "Interner ACME-Server (:8444)",
  publishesCrlOcsp8080: "Publiziert CRL & OCSP (:8080)",
  n3EndpointsServices: "3. Endgeräte & Dienste",
  windowsAdComputersUsers: "Windows AD Computer & User (:8445)",
  checkRevocationViaHttp: "Prüfen Sperrstatus via HTTP :8080",
  n1CreateOwnRoot: "Eigene Root-CA anlegen",
  lockedRootPassphraseArgon2id:
    "Der Schlüssel wird mit deiner Root-Passphrase verschlüsselt und nur zum Signieren einer Sub-CA entsperrt.",
  commonNameEG: "z. B. Corp Root G1",
  organizationEGExample: "z. B. Example Corp",
  slugOptionalEG: "z. B. corp-root",
  countryCh: "z. B. CH",
  validityYears: "Laufzeit (Jahre, {min}–{max})",
  localityOptionalEG: "z. B. Zürich",
  rootOfflinePassphraseMin: "Root-Offline-Passphrase (min. 12 Zeichen)",
  createRootCa: "Root-CA erzeugen",
  n2DeriveIssuingSub: "Ausstellende Sub-CA anlegen",
  selectInternalRootCa:
    "Wähle eine eigene Root-CA aus oder erzeuge einen externen Sub-CA-CSR für XCA, OpenSSL, Easy-RSA oder AD CS.",
  externalCsrXcaOpenssl: "— Externer CSR (für XCA / OpenSSL / AD CS Root-CA) —",
  internalRootCa: "Eigene Root-CA:",
  passphraseSelectedRootCa: "Passphrase der gewählten Root-CA zum Signieren",
  subCaCommonName: "z. B. Corp Issuing CA 01",
  subCaSlugE: "z. B. issuing-01",
  organizationO: "Organisation (O)",
  orgUnitOu: "Abteilung (OU), optional",
  permittedDnsDomainsOptional: "z. B. intern.ch, lab.local",
  signActivateIssuingSub: "Ausstellende Sub-CA signieren & aktivieren",
  generateSubCaCsr: "Sub-CA CSR generieren",
  existingCasRevocationEndpoints:
    "Vorhandene CAs & Sperrlisten-Endpunkte (Port 8080)",
  caCreatedTenantYet: "Noch keine CA in diesem Mandanten angelegt.",
  nameSlug: "Name / Slug",
  type: "Typ",
  crlOcspEndpoints: "CRL & OCSP Endpunkte",
  publicDownloadGpoIntune: "Public-Download (GPO / Intune)",
  publicCrt: "Öffentlich (.crt)",
  chainPem: "Kette (.pem)",
  distributingPublicCaCertificates:
    "Verteilung der öffentlichen CA-Zertifikate per Windows GPO, Microsoft Intune & Linux/macOS",
  computerConfigurationPoliciesWindows:
    "Computerkonfiguration → Richtlinien → Windows-Einstellungen → Sicherheitseinstellungen → Richtlinien für öffentliche Schlüssel: Root-CA (.crt) unter «Vertrauenswürdige Stammzertifizierungsstellen», Issuing Sub-CA (.crt) unter «Zwischenzertifizierungsstellen» importieren.",
  devicesConfigurationCreateProfile:
    "Geräte → Konfiguration → Profil erstellen → Plattform (Windows/macOS/iOS) → «Vertrauenswürdiges Zertifikat»: Je ein Profil für Root-CA (.crt) und Sub-CA (.crt) hochladen und den Gerätegruppen zuweisen.",
  linuxCopyCrtUsr:
    "Linux: .crt nach /usr/local/share/ca-certificates/ kopieren und «update-ca-certificates» ausführen. macOS: In Schlüsselbundverwaltung → System importieren und «Immer vertrauen» setzen.",
  issueInternalCertificate: "Internes Zertifikat ausstellen",
  displayNameEG: "z. B. Exchange Mail",
  commonNameFqdnE: "z. B. mail.example.com",
  dnsSansCommaSeparated: "z. B. mail.example.com, autodiscover.example.com",
  ipSansEG: "z. B. 10.0.10.1, 192.168.1.1",
  emailSansEG: "z. B. admin@example.com",
  optionalSubjectCmdbFields:
    "Optionale Subject- & CMDB-Felder (O, OU, C, Owner, Notiz)",
  responsibleOwner: "Verantwortlich / Owner",
  notesTicketRef: "Notiz / Ticket-Ref",
  issueCertificateNow: "Zertifikat jetzt ausstellen",
  internalAcmeVsPublic:
    "Interner ACME vs. Public-ACME-Proxy: Welches Zertifikat erhält der Client?",
  selectionGuessedDomainName:
    "Die Auswahl erfolgt nicht automatisch über den Domainnamen, sondern explizit über die konfigurierte ACME Directory-URL auf Port :8444:",
  internalCertOwnIssuing:
    "Internes Zertifikat (eigene ausstellende Sub-CA): https://<server>:8444/acme/<sub-ca-slug>/directory + EAB dieser Sub-CA",
  publicCertLetS:
    "Öffentliches Zertifikat (Let's Encrypt via DNS-01): https://<server>:8444/acme/public/<dns-provider-id>/directory + EAB",
  internalAcmeEabGenerator: "Interner ACME EAB-Generator (Synology / win-acme)",
  descriptionEGSynology: "Beschreibung (z. B. Synology NAS01)",
  allowedFqdnsWildcardsE:
    "Erlaubte FQDNs / Wildcards (z. B. nas01.example.com,*.nas.example.com)",
  generateEabToken: "EAB-Token generieren",
  commandsCopiedClipboard: "Befehle in Zwischenablage kopiert.",
  issuedCertificates: "Ausgestellte Zertifikate",
  reasonUnspecified: "Nicht angegeben",
  reasonKeyCompromise: "Schlüssel kompromittiert",
  reasonSuperseded: "Ersetzt",
  reasonCessation: "Betrieb eingestellt",
  noActiveSubCaHint:
    "Es gibt noch keine aktive ausstellende Sub-CA. Zum Ausstellen von Zertifikaten richtest du zuerst die Root-CA und eine Sub-CA ein.",
  goToSetup: "Sub-CA einrichten",
  eabTarget: "— Ziel des Tokens wählen —",
  eabTargetInternal: "Interner ACME (Sub-CA)",
  eabTargetProxy: "Public-ACME-Proxy (DNS-Provider)",
  eabCidrsOptional: "Quell-Netze (optional), z. B. 10.10.0.0/16",
  openInInventory: "In Zertifikate ansehen",
  crlUrlsSaved:
    "Sperr- und AIA-URLs für {slug} gespeichert – gilt für neu ausgestellte Zertifikate.",
  crlUrlsLabel: "Sperr- und AIA-URLs von {slug} bearbeiten",
  urlKindCrl: "CRL",
  urlKindOcsp: "OCSP",
  urlKindAia: "AIA",
  crlUrlsHint:
    "Eine URL pro Zeile (CRL und AIA: http, https oder ldap; OCSP: http oder https). Eigene URLs ersetzen den Standard, leer = Standard. Gilt nur für Zertifikate, die diese CA neu ausstellt – bei einer Root also für neue Sub-CAs.",
  crlUrlsSave: "Speichern",
  crlUrlsCancel: "Abbrechen",
  tabRoot: "Root-CA",
  tabSubCa: "Sub-CA",
  rootPageIntro:
    "Eine Root-CA brauchst du nur, wenn AutoCert die oberste Instanz deiner PKI ist. Hast du schon eine (AD CS, Offline-Root, XCA), überspringe diese Seite und erzeuge unter „Sub-CA“ einen Antrag (CSR) dafür.",
  subPageIntro:
    "Die Sub-CA stellt die Zertifikate aus, auch über ACME. Lass sie von deiner AutoCert-Root-CA signieren oder erzeuge einen CSR für eine bestehende Root; das signierte Zertifikat lädst du danach unter „Offline-Root / AD CS“ hoch.",
  fieldCommonName: "Common Name (CN)",
  fieldSlug: "Slug (Kurzname), optional",
  fieldSlugHelp:
    "Kleinbuchstaben, Ziffern und Bindestrich, eindeutig. Steht in der ACME-URL. Leer = aus dem Common Name gebildet.",
  fieldKeyAlgorithm: "Schlüsselalgorithmus",
  fieldLocality: "Ort (L), optional",
  fieldCountry: "Land (C, 2 Buchstaben), optional",
  rootPassphraseHelp:
    "Schützt den privaten Schlüssel der Root-CA. Du brauchst sie für jede neue Sub-CA – ohne sie ist die Root nicht mehr nutzbar.",
  fieldSigner: "Signiert von",
  noRootYet:
    "Noch keine eigene Root-CA vorhanden – ohne Root wird ein CSR erzeugt. Eigene Root anlegen:",
  subValidityHelp: "Höchstens so lange wie die Root-CA.",
  fieldPermittedDomains: "Erlaubte DNS-Domains (Namensbeschränkung), optional",
  fieldPermittedDomainsHelp:
    "Kommagetrennt. Die Sub-CA kann dann nur Namen in diesen Domains und ihren Subdomains ausstellen (RFC 5280 Name Constraints).",
  fieldCustomCrl: "Eigene CRL-URLs, optional",
  fieldCustomCrlHelp:
    "Kommagetrennt (http:// oder ldap://). Ersetzen die AutoCert-CRL-URL in den ausgestellten Zertifikaten, z. B. für einen AD-CDP. Leer = AutoCert-CRL.",
  fieldIssuingCa: "Ausstellende Sub-CA",
  fieldDisplayName: "Anzeigename",
  fieldDisplayNameHelp:
    "Nur für die Übersicht in AutoCert, steht nicht im Zertifikat.",
  fieldProfile: "Zertifikatsprofil",
  fieldSanDns: "Weitere DNS-Namen (SAN), optional",
  fieldSanDnsHelp:
    "Kommagetrennt; *.example.com nur als erstes Label. Leer = nur der Common Name. Gibst du Namen an, nimm den Common Name mit auf – Browser prüfen nur die SANs.",
  fieldValidityDays: "Gültigkeit (Tage, 1–{max})",
  fieldSanIps: "IP-Adressen (SAN), optional",
  fieldSanEmails: "E-Mail-Adressen (SAN), optional",
  codeSigningHint:
    "Für signierte Skripte und Programme (Authenticode, PowerShell). Als Common Name den Herausgeber angeben, z. B. „Firma AG IT“. Windows vertraut der Signatur nur, wenn die Root-CA auf den Geräten verteilt ist (GPO/Intune); SmartScreen-Reputation gibt es nur mit einem öffentlichen Code-Signing-Zertifikat.",
  crlBaseLocalhostWarning:
    "Die Basis-URL für Sperrlisten zeigt noch auf localhost. Sie wird fest in jedes neue CA- und Server-Zertifikat geschrieben – Clients könnten die Sperrung dann nicht prüfen. Lege sie vor dem Ausstellen fest.",
  crlBaseSetNow: "Basis-URL festlegen",
  customUrlsSummary: "Abweichende Sperrlisten-URLs (optional)",
  crlBaseLocalhostTitle: "Sperrlisten-URL zeigt auf localhost",
  crlUrlsDefault: "Standard-URLs",
  crlUrlsCustom: "Abweichend",
} as const;
