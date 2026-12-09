export default {
  monitoringEndpointSavedChecked:
    "Überwachungsendpunkt gespeichert und live geprüft.",
  endpointReCheckedSuccessfully: "Endpunkt erfolgreich neu geprüft.",
  deleteMonitoredEndpoint: "Überwachung löschen?",
  longerMonitoredOpenAlerts:
    "„{name}“ wird nicht mehr überwacht; offene Alarme dazu werden nicht mehr aktualisiert.",
  monitoringEndpointRemoved: "Überwachungsendpunkt entfernt.",
  incidentClosed: "Incident geschlossen.",
  alertChannelsSaved: "Alarmkanäle dauerhaft gespeichert.",
  alertChannelsTeamsPsa: "Alarmkanäle (Teams/PSA/SMTP/M365)",
  adLdapsEntraId: "AD LDAPS & Entra ID Konfiguration gespeichert.",
  monitoringAlerting: "Überwachung",
  liveTlsChecksIncident:
    "TLS-Endpunkte dauerhaft überwachen, einzelne Hosts einmalig prüfen und bei Problemen alarmieren.",
  liveEndpointsIncidents: "Endpunkte & Vorfälle",
  alertChannelsTeamsPsa2: "Alarmkanäle",
  monitorTlsEndpointContinuously: "TLS-Endpunkt dauerhaft überwachen",
  nameEGExchange: "z. B. Exchange OWA extern",
  optionalCheckExpectedCertificate: "— nicht prüfen —",
  createEndpointCheckNow: "Endpunkt anlegen & jetzt prüfen",
  prtgPrometheusEndpoints: "PRTG & Prometheus Endpunkte:",
  monitoredTlsEndpoints: "Überwachte TLS-Endpunkte ({count})",
  permanentEndpointsConfiguredYet:
    "Noch keine dauerhaften Endpunkte hinterlegt.",
  remainingLifetime: "· Restlaufzeit:",
  days: "Tage",
  check: "Prüfen",
  incidentsAlertHistory: "Vorfälle & Alarmverlauf ({count})",
  incidentsMonitoredCertificatesHealthy:
    "Keine Incidents vorhanden – alle überwachten Zertifikate sind gesund.",
  close: "Schliessen",
  expiryWarningsUnreachableEndpoints:
    "Bei Ablaufwarnungen oder nicht erreichbaren Endpunkten sendet AutoCert genau ein Event und schliesst es bei Selbstheilung automatisch.",
  sendTestAlert: "Test-Alarm senden",
  psaTicketSystemWebhook: "PSA / Ticketsystem Webhook URL",
  webhookHmacSha256Secret: "Webhook HMAC-SHA256 Secret",
  signatureSecretXAutocert: "Signatur-Secret (X-AutoCert-Signature)",
  senderFrom: "Absender (From)",
  recipientsCommaSeparated: "Empfänger (kommagetrennt)",
  microsoft365GraphApi: "E-Mail über Microsoft 365",
  modernOauth2EmailDelivery:
    "Versand über die Graph API (OAuth2) statt SMTP mit Basic-Auth. Benötigt eine Entra-App-Registrierung mit der Application-Permission Mail.Send.",
  clientSecret: "Client Secret",
  senderMailboxEG: "Absender-Postfach (z. B. autocert@example.com)",
  recipientsCommaSeparatedE: "Empfänger (kommagetrennt, z. B. pki@example.com)",
  saveAlertChannels: "Alarmkanäle speichern",
  enableAdLdapsSign: "AD LDAPS Anmeldung aktivieren",
  defaultUpnDomainSuffix: "Standard UPN Domain-Suffix (z. B. @firma.intern)",
  defaultTenant: "— Standard-Mandant —",
  tenantauditorReadOnly: "TenantAuditor (Read-Only)",
  enableMicrosoftEntraId: "Microsoft Entra ID OIDC aktivieren",
  ssoNotice:
    "AD-Benutzer melden sich mit UPN und Domänenpasswort an, Entra-ID-Benutzer über „Mit Microsoft anmelden“. Der Benutzer muss vorher in AutoCert angelegt sein – dort wird auch die Rolle festgelegt.",
  clientSecretOptionalPublic: "Client Secret (optional bei Public PKCE)",
  redirectUrlEG:
    "Redirect URL (z. B. https://autocert.firma.ch:8443/api/v1/auth/entra/callback)",
  saveSsoConfiguration: "SSO-Konfiguration speichern",
  adLdapsConnectionTest: "AD LDAPS Verbindungstest",
  adLdapsTestOk: "AD-LDAPS-Verbindung erfolgreich.",
  testsTls12:
    "Testet einen TLS-1.2/1.3-geschützten LDAP Simple Bind direkt gegen den eingetragenen Domain Controller (Port 636).",
  testUserUpnE: "Test-Benutzer UPN (z. B. pki-test@firma.intern)",
  testPassword: "Test-Passwort",
  testAdLdapsBind: "AD LDAPS Bind testen",
  firewallHintEndpoint: "TLS-Endpunkt {host}:{port}",
  firewallHintSso: "Identity SSO (AD LDAPS / Entra ID)",
  alertWhenTitle: "Wann wird alarmiert?",
  alertWhenEndpoint: "Ein überwachter TLS-Endpunkt ist nicht erreichbar.",
  alertWhenExpiry:
    "Das Zertifikat eines überwachten Endpunkts läuft bald ab, ist ungültig oder nicht das erwartete (Fingerabdruck).",
  alertWhenFailure:
    "Eine automatische Erneuerung oder eine Verteilung auf ein Ziel ist fehlgeschlagen.",
  alertWhenInventory:
    "Ein Zertifikat in AutoCert läuft bald ab und wird nicht automatisch erneuert (importiert oder von einem ACME-Client bezogen) – ab der Erneuerungsfrist, kritisch ab 3 Tagen.",
  channelConfigured: "eingerichtet",
  channelOff: "aus",
  chTeams: "Microsoft Teams",
  chTeamsHelp:
    "In Teams im Kanal › Workflows › „Beim Empfang einer Webhook-Anforderung posten“ einrichten und die angezeigte URL hier einfügen. Alarme kommen als Adaptive Card.",
  teamsUrl: "Workflow-Webhook-URL",
  chSmtp: "E-Mail über SMTP",
  chSmtpHelp:
    "Interner Mail-Relay ohne Anmeldung (Port 25 oder 587). Für Microsoft 365 ohne Relay die Karte „Microsoft 365“ verwenden.",
  smtpHost: "SMTP-Relay (Host:Port)",
  m365TenantId: "Entra Tenant ID (GUID)",
  m365ClientId: "Client ID (App ID)",
  chTicket: "Ticketsystem (Webhook)",
  chTicketHelp:
    "AutoCert sendet beim Öffnen und Schliessen eines Incidents JSON per POST (incident.created / incident.resolved). Mit Secret signiert im Header X-AutoCert-Signature (HMAC-SHA256).",
  testChannelOk: "Test an {name} gesendet.",
  activeChannels: "Aktiv: {list}",
  noChannelYet:
    "Noch kein Kanal eingerichtet – Alarme werden nirgends hin gesendet.",
  epName: "Bezeichnung",
  epHost: "Host",
  epPort: "Port",
  epProtocol: "Protokoll",
  epExpectedCert: "Erwartetes Zertifikat (optional)",
  epExpectedCertHint:
    "Meldet, wenn der Server ein anderes Zertifikat ausliefert.",
  addEndpoint: "Endpunkt hinzufügen",
  closeForm: "Formular schliessen",
} as const;
