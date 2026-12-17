import type { Messages } from "../../types";

const publicAcme: Messages["publicAcme"] = {
  dns01ProviderSaved: "DNS-01 provider “{provName}” saved.",
  deleteDnsProvider: "Delete DNS provider?",
  removedPublicCertificatesUsing:
    '"{name}" will be removed. Public certificates using this provider for DNS-01 can no longer be renewed.',
  dnsProviderDeleted: "DNS provider deleted.",
  publicAcmeAccountCreated: "ACME account with ECDSA P-256 key created.",
  deleteAcmeAccount: "Delete ACME account?",
  removedAccountKeyLost:
    "“{name}” will be deactivated at the CA and removed. The account key is lost for good; existing certificates can no longer be revoked with it.",
  acmeAccountRemoved: "ACME account deactivated at the CA and removed.",
  acmeAccountRemovedNotDeactivated: "ACME account removed, but the CA could not be reached – the account is still active there. Details in the audit log.",
  publicCertificateIssuedSuccessfully:
    "Public certificate issued successfully via DNS-01!",
  n100OutboundOnlyInbound:
    "Let's Encrypt and others via DNS-01 – wildcards too, no inbound ports.",
  dns01ProvidersTemplates: "DNS providers",
  publicCasAccounts: "ACME accounts",
  orderWildcardFqdn: "Order certificate",
  configuredDns01Providers: "Configured DNS-01 Providers",
  addNewDnsProvider: "Add New DNS Provider",
  dns01ProviderConfigured:
    "No DNS-01 provider configured in this tenant yet. Select a provider below.",
  driver: "Driver",
  cnameAliasZone: "CNAME Alias Zone",
  publicAcmeProxySynology: "Public ACME Proxy (Synology/Exchange)",
  dbProtection: "DB Protection",
  directMode: "Direct Mode",
  europeanRegionalDnsProviders: "European & Regional DNS Providers",
  directApi: "Direct API",
  cnameDelegation: "CNAME Delegation",
  globalDns01Apis: "Global DNS-01 APIs",
  cnameDelegationWizard: "CNAME Delegation Wizard",
  guideFor: "Guide for",
  displayNameAutocert: "Display Name in AutoCert *",
  eG: "e.g.",
  isolatedCnameChallengeZone: "Isolated CNAME Challenge Zone",
  optional: "(optional)",
  saveDns01Provider: "Save DNS-01 Provider",
  howSecureCnameDelegation: "How secure CNAME delegation works for {name}:",
  n1ConfigureApiCapable:
    "1. Configure an API-capable challenge provider once (e.g. Cloudflare, Hetzner, Infomaniak) and enter your challenge zone (e.g. acme-auth.example.com) in Isolated CNAME Challenge Zone.",
  n2CalculateVerifyExact:
    "2. Calculate and verify the exact CNAME record for your domain at {name} using the Live CNAME Calculator below.",
  interactiveCnameDelegationCalculator:
    "Interactive CNAME Delegation Calculator & Live DNS Checker",
  calculatesExactDnsRecord:
    "Calculates the exact DNS record for domains without direct API access and verifies it live in public DNS.",
  checkDnsCnameLive: "Check DNS / CNAME Live",
  targetDomainEG: "Target Domain (e.g. app.example.org)",
  apiDrivenChallengeZone:
    "Your API-driven challenge zone (empty = direct mode)",
  currentlyObservedDns: "Currently observed in DNS:",
  howDoesDns01: "How Does DNS-01 Work? (Direct API vs. CNAME Delegation)",
  inboundPort80443: "No Inbound Port 80/443 Needed",
  outbound443Https: "Outbound :443 HTTPS",
  setTxtChallengeVia: "Set TXT challenge via API",
  acmeCaVerifiesTxt: "ACME CA verifies TXT record",
  receiveWildcardCertificate: "Receive wildcard certificate",
  pathDirectApiCloudflare: "Path A: Direct API (Cloudflare, Route53, Hetzner…)",
  pathBCnameDelegation: "Path B: CNAME Delegation (DNS Providers without API)",
  acmeExampleComAutocert: "↳ acme.example.com (AutoCert API zone)",
  queriesPublicDns: "Queries public DNS,",
  followsCnameAutomatically: "follows CNAME automatically.",
  worksInternalOnlyServers: "Works for internal-only servers",
  createPublicCaAccount: "Create ACME account",
  autocertAutomaticallyGeneratesDedicated:
    "AutoCert automatically creates a dedicated account key (ECDSA P-256) and stores it encrypted in the tenant.",
  selectCaTemplate: "Select CA Template",
  letSEncryptStaging: "Let's Encrypt – Staging (Recommended for Testing)",
  letSEncryptProduction: "Let's Encrypt – Production (Free)",
  zerosslEab: "ZeroSSL (with EAB)",
  googleTrustServicesEab: "Google Trust Services (with EAB)",
  customCommercialCaSwisssign:
    "Custom / Commercial CA (SwissSign, Sectigo, DigiCert)",
  acmeDirectoryUrl: "ACME directory URL *",
  contactEMailCa: "Contact e-mail (for CA expiry warnings) *",
  createCaAccount: "Create ACME account",
  storedAcmeAccountsTitle: "Stored ACME accounts",
  publicCaAccountYet: "No ACME account yet.",
  requestPublicFqdnWildcard:
    "Request a public FQDN or wildcard certificate via DNS-01",
  automaticallySets: "Automatically sets the",
  txtRecordSelectedDns:
    "TXT record at the selected DNS provider (or in your isolated CNAME challenge zone), waits for propagation, obtains the certificate outbound on port 443 and cleans the TXT record up again.",
  publicCaAccount: "ACME account *",
  dns01ApiProvider: "DNS-01 API provider *",
  internalName: "Internal name *",
  eGWildcardCompany: "e.g. Wildcard Company.ch",
  keyAlgorithm: "Key algorithm",
  ecdsaP256Modern: "ECDSA P-256 (modern & fast)",
  rsa4096MaximumCompatibility: "RSA 4096 (maximum compatibility)",
  mainDomainWildcardCommon: "Main domain / wildcard (common name, e.g.",
  or: "or",
  additionalSanDomains: "Additional SAN domains",
  optionalCommaSeparatedE: "(optional, comma-separated, e.g. company.ch)",
  orderCnPlaceholder: "*.company.ch or mail.company.ch",
  orderSanPlaceholder: "company.ch, vpn.company.ch",
  runningAcmeDns01: "Running ACME DNS-01 validation…",
  obtainCertificateNowVia: "Obtain certificate now via DNS-01 (outbound)",
  issuedNextStep:
    "Certificate for {cn} issued. Next step: deploy it to a system.",
  deployNow: "Deploy now",
  dnsCheck: "Check DNS (CAA, DNSSEC, name servers)",
  dnsChecking: "Checking DNS …",
  dnsStatusOk: "OK",
  dnsStatusWarn: "Note",
  dnsStatusFail: "Problem",
  dnsCaaAllowed: "CAA at {name} allows {issuer} ({tag}).",
  dnsCaaForbidden:
    "CAA at {name} forbids {issuer} – the order would fail. Allowed: {values}. Add an {tag} record for {issuer} or choose another CA.",
  dnsCaaMethod:
    "CAA at {name} only allows the validation methods {methods}; AutoCert uses dns-01. Add validationmethods=dns-01.",
  dnsCaaCritical:
    "CAA at {name} contains the unknown critical property “{tag}” – no CA may issue then.",
  dnsCaaNone:
    "No CAA record for {name}: any CA may issue certificates. Recommended – allow only your CA and only via DNS-01:",
  dnsCaaIssuerUnknown:
    "CAA at {name} allows: {values}. The CAA identity of this CA is unknown – check yourself whether it is included.",
  dnsLookupFailed: "DNS lookup for {name} failed: {error}",
  dnsDnssecOk:
    "DNSSEC: answers for {name} are signed and were validated by the resolver.",
  dnsDnssecNone:
    "DNSSEC: answers for {name} are not validated (unsigned zone or non-validating resolver). With DNSSEC, CAA and challenge records cannot be forged.",
  dnsDnssecServfail:
    "DNSSEC validation failure (SERVFAIL) for {name}: the resolver rejected the signature – public CAs will refuse issuance.",
  dnsNsOk:
    "All {count} name servers of {zone} return the same serial ({serials}).",
  dnsNsMismatch:
    "Name servers of {zone} are out of sync ({serials}) {servers} – challenge records then arrive late.",
  dnsNsUnreachable:
    "Name servers of {zone} unreachable: {servers}. Check outbound DNS (port 53) from the AutoCert server.",
  stepDirectory: "CA directory loaded ({url})",
  stepCaaOk: "CAA allows issuance by {issuer}",
  stepCnameOk: "CNAME delegation to {alias} in place",
  stepAccount: "ACME account ready ({email})",
  stepOrderCreated: "Order created for {names}",
  stepTxtSet: "TXT record set: {record}",
  stepPropagationWait:
    "Waiting for the authoritative name servers to serve the TXT ({servers}, at most {timeout} s)",
  stepPersistFound: "Persistent record {record} found – dns-persist-01 without a new TXT record",
  stepPersistHint: "The CA offers dns-persist-01: set {record} TXT \"{value}\" once, then {name} needs no TXT record per order",
  stepPropagationOk: "TXT visible on all authoritative name servers",
  stepChallengeTriggered: "Challenge for {name} triggered at the CA",
  stepValidating: "The CA is checking the TXT record …",
  stepValidated: "The CA validated all names",
  stepFinalized: "Certificate request (CSR) submitted",
  stepIssued: "Certificate issued (serial {serial}, valid until {not_after})",
  stepCleanup: "TXT records removed again ({count})",
  jobRunning: "running …",
  jobOk: "succeeded",
  jobFailed: "failed",
  jobHistoryOrders: "Recent orders",
  jobHistoryTests: "Recent DNS tests",
  jobHistoryEmpty: "No jobs since the last server restart.",
  jobLogTitle: "Log: {subject}",
  providerUpdated: 'DNS provider "{name}" saved',
  providerToolsTitle: "{name}: edit and test",
  providerEditTest: "Edit and test {name}",
  aliasHint: "Only fill in for CNAME delegation, otherwise leave empty.",
  propagationSeconds: "Propagation time (seconds)",
  dnsTestHint:
    "The test sets a TXT record through this provider, waits until all authoritative name servers serve it, and deletes it again – without Let's Encrypt and its rate limits.",
  dnsTestDomain: "Domain to test",
  dnsTestRun: "Test DNS-01",
  toolsClose: "Close",
  toolsSave: "Save",
  orderPrereq:
    "To order, you need an ACME account with a public CA and a DNS provider with API access. Still missing:",
  helpStaging:
    "Let's Encrypt test environment: generous rate limits, but certificates are not trusted. Ideal for trying out DNS providers and workflows.",
  helpProduction:
    "Real, trusted certificates. Let's Encrypt limits e.g. to 50 certificates per domain and week – test with staging first.",
  helpEab:
    "This CA requires External Account Binding (EAB): key ID and HMAC key come from your account with the CA (ZeroSSL: Dashboard › Developer; Google: gcloud publicca external-account-keys create).",
  preferredChainLabel: "Preferred chain (optional)",
  preferredChainHelp:
    "Common name of the issuer of the topmost certificate, e.g. \"ISRG Root X1\". If the CA offers a matching alternate chain, it is stored; otherwise the default chain.",
  preferredChainShown: "Chain: {name}",
  dnsCaaAccountUri:
    "CAA at {name} restricts issuance to another ACME account ({account}) – ordering with this account would fail.",
  acmeProfileLabel: "ACME certificate profile (CA meta)",
  acmeProfileDefault: "CA default profile",
  allowedDomainsCol: "Allowed domains",
  allDomainsAllowed: "All domains allowed",
  allowedDomainsLabel: "Allowed domains for DNS-01 (comma-separated)",
  allowedDomainsHint:
    "Optional: restricts orders and proxy requests through this DNS provider to matching domains/wildcards.",
};

export default publicAcme;
