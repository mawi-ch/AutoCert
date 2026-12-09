import type { Messages } from "../../types";

const adEnrollment: Messages["adEnrollment"] = {
  adAutoEnrollmentConfiguration: "AD Auto-Enrollment configuration saved.",
  modularWindowsCaAd: "Modular Windows CA / AD Auto-Enrollment Engine",
  disabled: "Disabled",
  isolatedDedicated4thHttps:
    "Isolated on a dedicated 4th HTTPS listener ({v1}). Provides native Microsoft MS-XCEP/MS-WSTEP (CEP/CES) and GPO-based Computer & User auto-enrollment with Strong SID Mapping (KB5014754) replacing Windows AD CS.",
  enableModule: "Enable module",
  disableModule: "Disable module",
  flowWindowsAdAuto: "Flow: Windows AD Auto-Enrollment via GPO",
  n1ActiveDirectoryGpo: "1. Active Directory & GPO",
  gpoPushesCepCes: "GPO pushes CEP/CES policy URL",
  n2WindowsClientsUsers: "2. Windows Clients / Users / DCs",
  pollPoliciesViaMs: "Poll policies via MS-XCEP",
  submitCsrViaMs: "Submit CSR via MS-WSTEP / JSON",
  n3AutocertWinCa: "3. AutoCert Win-CA",
  signsIssuingSubCa: "Signs with the issuing sub-CA",
  embedsStrongSidKb5014754: "Embeds the user/computer SID (strong mapping)",
  servesCrlOcsp8080: "Serves CRL/OCSP on :8080",
  adTemplatesProvisionerAccess: "AD Templates & Provisioner Access",
  issuingSubCa: "Issuing sub-CA *",
  templateAutocertComputerServerauth:
    "Template: AutoCert-Computer (ServerAuth + ClientAuth, 802.1X)",
  templateAutocertUserClientauth:
    "Template: AutoCert-User (ClientAuth + S/MIME + EFS + UPN)",
  templateAutocertDomaincontrollerLdaps:
    "Template: AutoCert-DomainController (LDAPS + KDC + SmartCard)",
  embedMicrosoftStrongCertificate:
    "Embed the SID for Microsoft strong certificate mapping (required for certificate logon since KB5014754)",
  validityDays: "Validity (Days)",
  provisionerUsername: "Provisioner Username",
  provisionerPassword: "Provisioner Password",
  setLeaveBlankKeep: "(set — leave blank to keep)",
  setStrongGpoCep: "Set strong GPO/CEP password",
  saveAdAutoEnrollment: "Save AD Auto-Enrollment Configuration",
  gpoDeploymentWindowsCep: "Deployment via GPO & Windows CEP/CES endpoints",
  powershellPackageAutomaticallyPublishes:
    "The PowerShell package automatically publishes Root & Issuing Sub-CA into Active Directory NTAuthCertificates and configures Computer/User auto-enrollment via port 8445.",
  urlCopied: "URL copied.",
  downloadDeployAutocertgpoPs1: "Download Deploy-AutoCertGPO.ps1",
  firewallHintWinCa: "Windows CA port :8445 ({state})",
  moduleEnabledToast: "Windows CA module turned on.",
  moduleDisabledToast: "Windows CA module turned off.",
  disableConfirmTitle: "Turn off the Windows CA module?",
  disableConfirmText:
    "Domain computers get no new certificates through auto-enrollment until the module is turned on again.",
};

export default adEnrollment;
