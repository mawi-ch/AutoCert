import type { Messages } from "../../types";

const monitoring: Messages["monitoring"] = {
  monitoringEndpointSavedChecked: "Monitoring endpoint saved and checked live.",
  endpointReCheckedSuccessfully: "Endpoint re-checked successfully.",
  deleteMonitoredEndpoint: "Delete monitored endpoint?",
  longerMonitoredOpenAlerts:
    '"{name}" will no longer be monitored; open alerts for it will not be updated anymore.',
  monitoringEndpointRemoved: "Monitoring endpoint removed.",
  incidentClosed: "Incident closed.",
  alertChannelsSaved: "Alert channels saved.",
  alertChannelsTeamsPsa: "Alert Channels (Teams/PSA/SMTP/M365)",
  adLdapsEntraId: "AD LDAPS & Entra ID configuration saved.",
  monitoringAlerting: "Monitoring",
  liveTlsChecksIncident:
    "Watch TLS endpoints continuously, check single hosts once and alert on problems.",
  liveEndpointsIncidents: "Endpoints & incidents",
  alertChannelsTeamsPsa2: "Alert channels",
  monitorTlsEndpointContinuously: "Monitor TLS Endpoint Continuously",
  nameEGExchange: "e.g. Exchange OWA external",
  optionalCheckExpectedCertificate: "— do not check —",
  createEndpointCheckNow: "Create endpoint & check now",
  prtgPrometheusEndpoints: "PRTG & Prometheus endpoints:",
  monitoredTlsEndpoints: "Monitored TLS endpoints ({count})",
  permanentEndpointsConfiguredYet: "No permanent endpoints configured yet.",
  remainingLifetime: "· Remaining lifetime:",
  days: "days",
  check: "Check",
  incidentsAlertHistory: "Incidents & alert history ({count})",
  incidentsMonitoredCertificatesHealthy:
    "No incidents – all monitored certificates are healthy.",
  close: "Close",
  expiryWarningsUnreachableEndpoints:
    "On expiry warnings or unreachable endpoints, AutoCert sends exactly one event and resolves it automatically upon recovery.",
  sendTestAlert: "Send Test Alert",
  psaTicketSystemWebhook: "PSA / ticket system webhook URL",
  webhookHmacSha256Secret: "Webhook HMAC-SHA256 secret",
  signatureSecretXAutocert: "Signature secret (X-AutoCert-Signature)",
  senderFrom: "Sender (From)",
  recipientsCommaSeparated: "Recipients (comma-separated)",
  microsoft365GraphApi: "Email via Microsoft 365",
  modernOauth2EmailDelivery:
    "Sent via the Graph API (OAuth2) instead of SMTP with basic auth. Requires an Entra app registration with the Mail.Send application permission.",
  clientSecret: "Client secret",
  senderMailboxEG: "Sender Mailbox (e.g. autocert@example.com)",
  recipientsCommaSeparatedE:
    "Recipients (comma-separated, e.g. pki@example.com)",
  saveAlertChannels: "Save Alert Channels",
  enableAdLdapsSign: "Enable AD LDAPS sign-in",
  defaultUpnDomainSuffix: "Default UPN domain suffix (e.g. @company.local)",
  defaultTenant: "— Default tenant —",
  tenantauditorReadOnly: "TenantAuditor (read-only)",
  enableMicrosoftEntraId: "Enable Microsoft Entra ID OIDC",
  ssoNotice:
    "AD users sign in with their UPN and domain password, Entra ID users via “Sign in with Microsoft”. The user must exist in AutoCert first – that is also where the role is set.",
  clientSecretOptionalPublic: "Client secret (optional for public PKCE)",
  redirectUrlEG:
    "Redirect URL (e.g. https://autocert.company.ch:8443/api/v1/auth/entra/callback)",
  saveSsoConfiguration: "Save SSO configuration",
  adLdapsConnectionTest: "AD LDAPS connection test",
  adLdapsTestOk: "AD LDAPS connection successful.",
  testsTls12:
    "Tests a TLS 1.2/1.3-protected LDAP simple bind directly against the configured domain controller (port 636).",
  testUserUpnE: "Test user UPN (e.g. pki-test@company.local)",
  testPassword: "Test password",
  testAdLdapsBind: "Test AD LDAPS bind",
  firewallHintEndpoint: "TLS endpoint {host}:{port}",
  firewallHintSso: "Identity SSO (AD LDAPS / Entra ID)",
  alertWhenTitle: "When are alerts sent?",
  alertWhenEndpoint: "A monitored TLS endpoint is unreachable.",
  alertWhenExpiry:
    "The certificate of a monitored endpoint expires soon, is invalid or is not the expected one (fingerprint).",
  alertWhenFailure: "An automatic renewal or a deployment to a target failed.",
  alertWhenInventory:
    "A certificate in AutoCert expires soon and is not renewed automatically (imported or obtained by an ACME client) – from the renewal window on, critical from 3 days.",
  channelConfigured: "configured",
  channelOff: "off",
  chTeams: "Microsoft Teams",
  chTeamsHelp:
    "In Teams, set up channel › Workflows › “Post to a channel when a webhook request is received” and paste the URL shown here. Alerts arrive as an Adaptive Card.",
  teamsUrl: "Workflow webhook URL",
  chSmtp: "Email via SMTP",
  chSmtpHelp:
    "Internal mail relay without authentication (port 25 or 587). For Microsoft 365 without a relay use the “Microsoft 365” card.",
  smtpHost: "SMTP relay (host:port)",
  m365TenantId: "Entra tenant ID (GUID)",
  m365ClientId: "Client ID (app ID)",
  chTicket: "Ticket system (webhook)",
  chTicketHelp:
    "AutoCert POSTs JSON when an incident opens and closes (incident.created / incident.resolved). With a secret it is signed in the X-AutoCert-Signature header (HMAC-SHA256).",
  testChannelOk: "Test sent to {name}.",
  activeChannels: "Active: {list}",
  noChannelYet: "No channel set up yet – alerts are not sent anywhere.",
  epName: "Name",
  epHost: "Host",
  epPort: "Port",
  epProtocol: "Protocol",
  epExpectedCert: "Expected certificate (optional)",
  epExpectedCertHint:
    "Reports when the server presents a different certificate.",
  addEndpoint: "Add endpoint",
  closeForm: "Close form",
};

export default monitoring;
