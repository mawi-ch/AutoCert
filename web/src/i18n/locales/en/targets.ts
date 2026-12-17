import type { Messages } from "../../types";

const targets: Messages["targets"] = {
  targetSavedSecurely: "Target “{targetName}” saved securely.",
  certificateAssignmentUpdated: "Certificate assignment updated.",
  deleteTarget: "Delete target?",
  removedStoredCredentialsLost:
    '"{name}" will be removed. Stored credentials are lost and the certificate there will no longer be renewed automatically. The certificate on the target itself is not touched.',
  targetRemoved: "Target removed.",
  agentCreatedStartCommand: "Agent “{name}” created – install script ready.",
  deleteAgent: "Delete agent?",
  agentLongerSignTargets:
    "The agent “{name}” can no longer sign in; targets using it no longer receive certificates. It must be recreated and reinstalled.",
  agentRemoved: "Agent removed.",
  targetConnectorsZeroInbound:
    "Deploy certificates to firewalls, servers and services – directly or through agents.",
  targetsRollout: "Targets",
  agentsSiteRelay: "Agents",
  liveTlsScanner: "Check once",
  connectNewTargetSystem: "Connect New Target System",
  firewallsHypervisors: "Appliances & servers",
  webCloud: "Web & Cloud",
  systemTemplate: "System Template *",
  eGFw01Pve01: "e.g. FW01 / pve01 / vCenter",
  connectionPath: "Connection path",
  directlyAutocertServerDirect:
    "Directly from the AutoCert server (direct push)",
  viaSiteRelayAgent: "Via site-relay agent in another network (segment, branch, VPN …)",
  executingAgent: "Executing agent *",
  selectRegisteredAgent: "— Select a registered agent —",
  assignedCertificateOptional: "Assigned certificate (optional)",
  assignLaterTarget: "— Assign later in the target —",
  saveTarget: "Save target",
  configuredTargetSystems: "Configured Target Systems",
  targetSystemConfiguredYet:
    "No target system configured yet. Select e.g. FortiGate, Proxmox, VMware vCenter, NGINX, or Windows DC on the left.",
  readyDeployedYet: "Ready (not deployed yet)",
  deployNow: "Deploy now",
  certificate: "Certificate:",
  assignCertificate: "— Assign Certificate —",
  howDoesAutocertAgent: "How Does an AutoCert Agent Work?",
  zeroInboundPrincipleAgent:
    "No inbound ports in the target network: the agent only opens an outbound mTLS connection to AutoCert (:8446).",
  outbound8446HttpsMtls: "Outbound :8446 HTTPS/mTLS",
  jobQueueVault: "Job Queue & Vault",
  signedEncrypted: "Signed & encrypted",
  modeLocalServerAgent: "Mode A: Local Server Agent",
  runsDirectlyWindowsDc:
    "Runs on Windows (IIS, RDS, Exchange, NPS, DC) or Linux",
  importsCertStoreReloads: "Imports cert into store & reloads service",
  modeBSiteRelay: "Mode B: Site-Relay (LAN Proxy)",
  oneAgentPerRemote: "One agent per network or site, even without VPN",
  pushesInsideCustomerLan: "Pushes to appliances in the local LAN",
  targetsCustomerLan: "Targets in the Other Network",
  precompiledAutocertAgentBinaries: "Agent program",
  inboundFirewallPortsRequired:
    "No inbound ports needed in the target network – the agent only connects outbound on port 8446.",
  oneClickAgentOnboarding: "One-click agent onboarding",
  agentNameEG: "Agent name (e.g. DC01 Zurich or site relay Bern)",
  enableSiteRelayRuns:
    "Enable as site relay (runs FortiGate/NetScaler/AD CRL locally in the other network)",
  mtlsClientCertificateIssuing: "Issue the agent's sign-in certificate from",
  selectCaAgentCertificate: "— Select the CA for the agent certificate —",
  registerAgentGenerateStart: "Register agent",
  registeredAgents: "Registered agents ({count})",
  agentRegisteredTenantYet: "No agent registered in this tenant yet.",
  liveTlsStarttlsLdaps: "Live TLS / STARTTLS / LDAPS / RDP scanner",
  checksRealTimeDelivered:
    "Checks in real time the delivered certificate, the chain and the remaining lifetime of a server.",
  mailServerSmtpStarttls: "Mail server SMTP + STARTTLS (25, 587)",
  microsoftRdpTerminalServer: "Microsoft RDP / terminal server TLS (3389)",
  checkEndpointLiveNow: "Check endpoint live now",
  liveMeasurementResult: "Live measurement result",
  clickCheckEndpointLive: "Click “Check endpoint live now” on the left (e.g.",
  deploymentTriggered: "Deployment started.",
  firewallHintTarget: "Target {name}",
  firewallHintAgent: "Agent {name}",
  addTarget: "Add target",
  installTitle: "Agent “{name}” registered – how to install it",
  installStep1: "Download the program:",
  installStep2: "Download the install script and put it in the same folder:",
  installStep3Win: "In that folder, run in PowerShell as administrator:",
  installStep3Linux: "In that folder, run as root:",
  installDone:
    "The agent then runs as a service, restarts with the server and shows up here as online.",
  installKeyWarning:
    "The script contains the agent's private key – delete it after installation.",
  installSingleFiles: "Individual files for manual installation",
  lastSeen: "Last seen: {time}",
  mtlsValidUntil: "mTLS certificate valid until {date}",
  agentJobsOpen: "{count} jobs open",
  agentJobsFailed: "{count} jobs failed",
  agentOutdated: "Different version than the server – update the agent",
  noIssuingCa:
    "An agent signs in with a certificate issued by an issuing sub-CA. Create one first.",
  noIssuingCaAction: "Set up sub-CA",
  noFittingAgent:
    "There is no matching agent for this template yet (same operating system).",
  noRelayAgent: "There is no agent with site relay enabled yet.",
  registerAgentNow: "Register agent",
  dockerTitle: "Run as a Docker container instead",
  dockerHint:
    "For a site relay or a file drop into mounted folders. Put the program file and docker-compose.yml into one folder and start:",
  dockerLimits:
    "In a container, reload commands do not reach the host, Windows roles do not work, and updates come with a new program file. Details in manual chapter 5.",
  probeChainOk: "Chain valid",
  probeChainFail: "Chain invalid",
  probeHostOk: "Hostname valid",
  probeHostFail: "Hostname mismatch",
  pqcKex: "PQC: {kex}",
};

export default targets;
