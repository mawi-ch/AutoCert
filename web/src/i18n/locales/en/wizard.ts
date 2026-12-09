import type { Messages } from "../../types";

const wizard: Messages["wizard"] = {
  stepOf: "Step {n} of {total}",
  steps: "Steps",
  done: "done",
  back: "Back",
  next: "Next",
  skip: "Skip",
  finish: "Finish",
  toDashboard: "To the dashboard",
  openPage: "Open {page}",
  crlBaseLabel: "Public base URL for CRL, OCSP and CA certificates",
  crlBaseSave: "Save",
  crlBaseLocalhost:
    "localhost is only reachable from the server itself. Clients could not check revocation lists.",
  crlBaseAskSuperadmin:
    "Only a super admin can do the basic setup. Ask them to complete these steps.",
  helpAccount:
    "An ACME account with the public CA (e.g. Let's Encrypt). An email address is enough to start; use staging to test without rate limits.",
  helpDns:
    "AutoCert proves domain control with DNS-01: it briefly creates a TXT record. Choose your DNS provider and enter an API key with as few rights as possible. With a challenge alias domain (CNAME) the key needs no access to the main zone.",
  helpOrder:
    "Order the first certificate, a wildcard (*.company.com) works too. AutoCert renews it automatically afterwards.",
  helpDeploy:
    "Deployment targets (firewalls, web servers, Windows servers …) receive renewed certificates automatically. Reach targets without direct access through the agent.",
  helpCrlBase:
    "AutoCert writes this URL into every certificate (revocation list, OCSP, CA certificate). All clients must reach it, e.g. http://pki.company.com:8080. Later changes only apply to new certificates.",
  helpRoot:
    "The root CA is the trust anchor. Its key is locked with a passphrase and only needed to sign sub-CAs. Keep the emergency card shown afterwards in a safe place.",
  helpSubCa:
    "The sub-CA (issuing CA) issues the actual certificates. Name constraints can optionally restrict it to your domains. Several sub-CAs (e.g. per site or purpose) are possible.",
  helpClientAccess:
    "So that servers fetch certificates themselves (certbot, win-acme, Synology …), open the sub-CA's ACME URL: either with an EAB token or without a token for specific domains and networks.",
  helpTestCert:
    "Issue a test certificate directly and check it in the browser or with openssl. Afterwards Certificates shows all details and checks.",
  helpMfa:
    "Protect your account with a second factor (authenticator app). With Microsoft sign-in, Entra ID provides MFA.",
  helpAlerting:
    "Choose where AutoCert sends alerts (Teams, email or ticket system). Fill in a channel and send a test – only then do you know alerts arrive.",
  settingsSaved: "Saved.",
  addressLabel: "DNS name of the AutoCert server",
  addressHint:
    "Clients, agents and ACME clients reach the server under this name. It is part of every ACME, EAB and agent URL. Restart AutoCert after saving: the self-generated TLS certificate is then recreated for this name.",
  addressPlaceholder: "autocert.company.com",
  addressLocalhost:
    "The server still runs as “localhost”. ACME, EAB and agent URLs only work on the server itself.",
  modulesLegend: "Which certificate sources do you need?",
  moduleInternalHint:
    "Your own root and sub-CA, internal ACME server, CRL and OCSP – for devices and services in your own network.",
  modulePublicHint:
    "Let's Encrypt & co. via DNS-01 – for publicly trusted certificates.",
  modulesGuard:
    "A module can only be switched off while it has not issued any valid certificates. Disabled modules do not appear in the quick start.",
  helpAddress:
    "First the name under which AutoCert is reachable – otherwise every ACME and EAB URL would say “localhost”. The name must resolve to this server in DNS.",
  helpModules:
    "Switch off what you do not need. You can change this later under System › Basic settings.",
  skipped: "skipped",
  resume: "Resume",
  addressLocalhostTitle: "Server address is still localhost",
};

export default wizard;
