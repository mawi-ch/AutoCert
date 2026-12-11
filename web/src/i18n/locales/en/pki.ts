import type { Messages } from "../../types";

const pki: Messages["pki"] = {
  rootCaCreatedSealed: "Root CA created & sealed offline at rest.",
  externalSubCaCsr:
    "External sub-CA CSR generated (ready for AD CS / root CA).",
  issuingSubCaActivated: "Issuing sub-CA “{common_name}” activated.",
  certificateSignedStoredSuccessfully:
    "Certificate signed and stored successfully.",
  acmeEabProvisionerToken: "ACME EAB provisioner token created.",
  n2TierPkiManagement:
    "Manage root and sub-CA, issue internal certificates, publish revocation lists.",
  casIssueCert: "CAs & Issue Cert",
  n2TierPkiArchitecture:
    "2-Tier PKI Architecture (Offline Root → Sub-CA → Endpoints)",
  supportsInternalRootCa: "Supports Internal Root CA, XCA, OpenSSL & AD CS",
  n1RootCaOffline: "1. Root CA (Offline / Air-Gapped)",
  autocertRootArgon2idLocked: "AutoCert root (passphrase protected)",
  externalXcaOpensslEasy: "Or external: XCA, OpenSSL, Easy-RSA, AD CS",
  signsSubCasOnly: "Signs Sub-CAs only (PathLen: 0)",
  n2IssuingSubCa: "2. Issuing sub-CA (AutoCert)",
  issuesTlsClientVpn: "Issues TLS, Client, VPN & AD certs",
  internalAcmeServer8444: "Internal ACME Server (:8444)",
  publishesCrlOcsp8080: "Publishes CRL & OCSP (:8080)",
  n3EndpointsServices: "3. Endpoints & Services",
  windowsAdComputersUsers: "Windows AD Computers & Users (:8445)",
  checkRevocationViaHttp: "Check revocation via HTTP :8080",
  n1CreateOwnRoot: "Create your own root CA",
  lockedRootPassphraseArgon2id:
    "The key is encrypted with your root passphrase and only unlocked when signing a sub-CA.",
  commonNameEG: "e.g. Corp Root G1",
  organizationEGExample: "e.g. Example Corp",
  slugOptionalEG: "e.g. corp-root",
  countryCh: "e.g. CH",
  validityYears: "Validity (years, {min}–{max})",
  localityOptionalEG: "e.g. Zurich",
  rootOfflinePassphraseMin: "Root Offline Passphrase (min. 12 chars)",
  createRootCa: "Create Root CA",
  n2DeriveIssuingSub: "Create an issuing sub-CA",
  selectInternalRootCa:
    "Select an internal Root CA or generate an external Sub-CA CSR for XCA, OpenSSL, Easy-RSA, or AD CS.",
  externalCsrXcaOpenssl: "— External CSR (for XCA / OpenSSL / AD CS Root CA) —",
  internalRootCa: "Internal Root CA:",
  passphraseSelectedRootCa: "Passphrase of selected Root CA for signing",
  subCaCommonName: "e.g. Corp Issuing CA 01",
  subCaSlugE: "e.g. issuing-01",
  organizationO: "Organization (O)",
  orgUnitOu: "Org unit (OU), optional",
  permittedDnsDomainsOptional: "e.g. intern.ch, lab.local",
  signActivateIssuingSub: "Sign & activate issuing sub-CA",
  generateSubCaCsr: "Generate Sub-CA CSR",
  existingCasRevocationEndpoints:
    "Existing CAs & Revocation Endpoints (Port 8080)",
  caCreatedTenantYet: "No CA created in this tenant yet.",
  nameSlug: "Name / Slug",
  type: "Type",
  crlOcspEndpoints: "CRL & OCSP Endpoints",
  publicDownloadGpoIntune: "Public Download (GPO / Intune)",
  publicCrt: "Public (.crt)",
  chainPem: "Chain (.pem)",
  distributingPublicCaCertificates:
    "Distributing Public CA Certificates via Windows GPO, Microsoft Intune & Linux/macOS",
  computerConfigurationPoliciesWindows:
    "Computer Configuration → Policies → Windows Settings → Security Settings → Public Key Policies: Import Root CA (.crt) into Trusted Root CAs and Issuing Sub-CA (.crt) into Intermediate CAs.",
  devicesConfigurationCreateProfile:
    "Devices → Configuration → Create profile → «Trusted certificate»: Upload one profile per Root CA (.crt) and Sub-CA (.crt) and assign to device groups.",
  linuxCopyCrtUsr:
    "Linux: Copy .crt to /usr/local/share/ca-certificates/ and run «update-ca-certificates». macOS: Import into System Keychain and set Always Trust.",
  issueInternalCertificate: "Issue Internal Certificate",
  displayNameEG: "e.g. Exchange Mail",
  commonNameFqdnE: "e.g. mail.example.com",
  dnsSansCommaSeparated: "e.g. mail.example.com, autodiscover.example.com",
  ipSansEG: "e.g. 10.0.10.1, 192.168.1.1",
  emailSansEG: "e.g. admin@example.com",
  optionalSubjectCmdbFields:
    "Optional Subject & CMDB Fields (O, OU, C, Owner, Notes)",
  responsibleOwner: "Responsible / Owner",
  notesTicketRef: "Notes / Ticket Ref",
  issueCertificateNow: "Issue Certificate Now",
  internalAcmeVsPublic:
    "Internal ACME vs. Public ACME Proxy: Which Certificate Does the Client Receive?",
  selectionGuessedDomainName:
    "Selection is not guessed from the domain name; it is determined explicitly by the ACME Directory URL configured on port :8444:",
  internalCertOwnIssuing:
    "Internal certificate (own issuing sub-CA): https://<server>:8444/acme/<sub-ca-slug>/directory + EAB of that sub-CA",
  publicCertLetS:
    "Public Cert (Let's Encrypt via DNS-01): https://<server>:8444/acme/public/<dns-provider-id>/directory + EAB",
  internalAcmeEabGenerator: "Internal ACME EAB Generator (Synology / win-acme)",
  descriptionEGSynology: "Description (e.g. Synology NAS01)",
  allowedFqdnsWildcardsE:
    "Allowed FQDNs / Wildcards (e.g. nas01.example.com,*.nas.example.com)",
  generateEabToken: "Generate EAB Token",
  issuedCertificates: "Issued Certificates",
  reasonUnspecified: "Unspecified",
  reasonKeyCompromise: "Key compromise",
  reasonSuperseded: "Superseded",
  reasonCessation: "Cessation of operation",
  noActiveSubCaHint:
    "There is no active issuing sub-CA yet. To issue certificates, first set up the root CA and a sub-CA.",
  goToSetup: "Set up a sub-CA",
  eabTarget: "— Select token target —",
  eabTargetInternal: "Internal ACME (sub-CA)",
  eabTargetProxy: "Public ACME proxy (DNS provider)",
  eabCidrsOptional: "Source networks (optional), e.g. 10.10.0.0/16",
  openInInventory: "View in certificates",
  crlUrlsSaved:
    "Revocation and AIA URLs for {slug} saved – applies to newly issued certificates.",
  crlUrlsLabel: "Edit revocation and AIA URLs of {slug}",
  urlKindCrl: "CRL",
  urlKindOcsp: "OCSP",
  urlKindAia: "AIA",
  crlUrlsHint:
    "One URL per line (CRL and AIA: http, https or ldap; OCSP: http or https). Custom URLs replace the default, empty = default. Applies only to certificates this CA issues from now on – for a root, to new sub-CAs.",
  crlUrlsSave: "Save",
  crlUrlsCancel: "Cancel",
  tabRoot: "Root CA",
  tabSubCa: "Sub-CA",
  rootPageIntro:
    "You only need a root CA if AutoCert is the top of your PKI. If you already have one (AD CS, offline root, XCA), skip this page and create a request (CSR) for it under “Sub-CA”.",
  subPageIntro:
    "The sub-CA issues the certificates, also via ACME. Have it signed by your AutoCert root CA or create a CSR for an existing root; then upload the signed certificate under “Offline root / AD CS”.",
  fieldCommonName: "Common name (CN)",
  fieldSlug: "Slug (short name), optional",
  fieldSlugHelp:
    "Lowercase letters, digits and hyphens, unique. Part of the ACME URL. Empty = derived from the common name.",
  fieldKeyAlgorithm: "Key algorithm",
  fieldLocality: "Locality (L), optional",
  fieldCountry: "Country (C, 2 letters), optional",
  rootPassphraseHelp:
    "Protects the root CA's private key. You need it for every new sub-CA – without it the root can no longer be used.",
  fieldSigner: "Signed by",
  noRootYet:
    "No root CA of your own yet – without one a CSR is created. Create a root:",
  subValidityHelp: "At most as long as the root CA.",
  fieldPermittedDomains: "Permitted DNS domains (name constraints), optional",
  fieldPermittedDomainsHelp:
    "Comma-separated. The sub-CA can then only issue names in these domains and their subdomains (RFC 5280 name constraints).",
  fieldCustomCrl: "Custom CRL URLs, optional",
  fieldCustomCrlHelp:
    "Comma-separated (http:// or ldap://). They replace the AutoCert CRL URL in issued certificates, e.g. for an AD CDP. Empty = AutoCert CRL.",
  fieldIssuingCa: "Issuing sub-CA",
  fieldDisplayName: "Display name",
  fieldDisplayNameHelp:
    "Only for the overview in AutoCert, not part of the certificate.",
  fieldProfile: "Certificate profile",
  fieldSanDns: "Additional DNS names (SAN), optional",
  fieldSanDnsHelp:
    "Comma-separated; *.example.com only as the first label. Empty = just the common name. If you add names, include the common name – browsers only check the SANs.",
  fieldValidityDays: "Validity (days, 1–{max})",
  fieldSanIps: "IP addresses (SAN), optional",
  fieldSanEmails: "Email addresses (SAN), optional",
  codeSigningHint:
    "For signed scripts and programs (Authenticode, PowerShell). Use the publisher as common name, e.g. “Company Ltd IT”. Windows only trusts the signature if the root CA is distributed to the devices (GPO/Intune); SmartScreen reputation requires a public code signing certificate.",
  crlBaseLocalhostWarning:
    "The base URL for revocation lists still points to localhost. It is written into every new CA and server certificate, so clients could not check revocation. Set it before issuing.",
  crlBaseSetNow: "Set base URL",
  customUrlsSummary: "Custom revocation list URLs (optional)",
  crlBaseLocalhostTitle: "Revocation list URL points to localhost",
  crlUrlsDefault: "Default URLs",
  crlUrlsCustom: "Custom",
  fieldPurpose: "Purpose (EKU restriction)",
  purposeGeneral: "General (all profiles)",
  purposeTlsServer: "TLS Server only (ServerAuth)",
  purposeTlsClientAd: "TLS Client & Active Directory",
  purposeCodeSigning: "Code Signing only",
  fieldMaxLeafValidityDays: "Max leaf validity (days, 1–397), optional",
  extendedConstraintsSummary: "Extended name constraints (IPs, email, exclusions), optional",
  fieldExcludedDomains: "Excluded DNS domains, optional",
  excludedDomainsEG: "e.g. restricted.corp.local",
  fieldPermittedIps: "Permitted IP ranges (CIDR), optional",
  permittedIpsEG: "e.g. 10.0.0.0/8, 192.168.0.0/16",
  fieldExcludedIps: "Excluded IP ranges (CIDR), optional",
  excludedIpsEG: "e.g. 10.255.0.0/16",
  fieldPermittedEmails: "Permitted email domains / addresses, optional",
  permittedEmailsEG: "e.g. company.com, admin@partner.com",
  downloadCsr: "Download CSR (.csr)",
  refreshRootCrl: "Refresh Root CRL",
  revokeSubCa: "Revoke Sub-CA",
  rootCrlRefreshed: "Root CRL for “{name}” re-signed.",
  subCaRevoked: "Sub-CA “{name}” revoked and Root CRL updated.",
  subCaRevokeConfirm:
    "Irreversibly revoke sub-CA “{name}” via the Root CA? All certificates issued by it will become untrusted.",
  caValidUntil: "Valid until {date}",
  issuanceModeGenerate: "Generate key in AutoCert",
  issuanceModeCsr: "Sign external CSR",
  csrPemLabel: "PKCS#10 CSR (PEM) *",
  csrUploadFile: "Load CSR file (.csr / .pem)",
  localityShort: "Locality (L)",
  caActionSubmit: "Execute with root passphrase",
  revokeReasonLabel: "Revocation reason (RFC 5280)",
};

export default pki;
