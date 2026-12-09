export default {
  adAutoEnrollmentConfiguration:
    "AD Auto-Enrollment Konfiguration gespeichert.",
  modularWindowsCaAd: "Modulare Windows-CA / AD Auto-Enrollment Engine",
  disabled: "DEAKTIVIERT",
  isolatedDedicated4thHttps:
    "Isoliert auf eigenem 4. HTTPS-Listener ({v1}). Bietet natives Microsoft MS-XCEP/MS-WSTEP (CEP/CES) sowie GPO-basiertes Computer- & User-Auto-Enrollment inkl. Strong-SID-Mapping (KB5014754) als Ersatz für eine Microsoft Windows CA.",
  enableModule: "Modul einschalten",
  disableModule: "Modul ausschalten",
  flowWindowsAdAuto: "Ablauf: Windows AD Auto-Enrollment per GPO",
  n1ActiveDirectoryGpo: "1. Active Directory & GPO",
  gpoPushesCepCes: "GPO verteilt CEP/CES-Policy URL",
  n2WindowsClientsUsers: "2. Windows Clients / User / DCs",
  pollPoliciesViaMs: "Pollen Policies via MS-XCEP",
  submitCsrViaMs: "Senden CSR via MS-WSTEP / JSON",
  n3AutocertWinCa: "3. AutoCert Win-CA",
  signsIssuingSubCa: "Signiert mit der ausstellenden Sub-CA",
  embedsStrongSidKb5014754:
    "Bettet die Benutzer-/Computer-SID ein (Strong Mapping)",
  servesCrlOcsp8080: "Prüft CRL/OCSP auf :8080",
  adTemplatesProvisionerAccess: "AD-Vorlagen & Provisioner-Zugang",
  issuingSubCa: "Ausstellende Sub-CA *",
  templateAutocertComputerServerauth:
    "Vorlage: AutoCert-Computer (ServerAuth + ClientAuth, 802.1X)",
  templateAutocertUserClientauth:
    "Vorlage: AutoCert-User (ClientAuth + S/MIME + EFS + UPN)",
  templateAutocertDomaincontrollerLdaps:
    "Vorlage: AutoCert-DomainController (LDAPS + KDC + SmartCard)",
  embedMicrosoftStrongCertificate:
    "SID für Microsoft Strong Certificate Mapping einbetten (nötig für Anmeldung per Zertifikat seit KB5014754)",
  validityDays: "Gültigkeit (Tage)",
  provisionerUsername: "Provisioner Benutzername",
  provisionerPassword: "Provisioner Passwort",
  setLeaveBlankKeep: "(gesetzt – leer lassen zum Beibehalten)",
  setStrongGpoCep: "Starkes GPO/CEP-Passwort setzen",
  saveAdAutoEnrollment: "AD Auto-Enrollment Konfiguration speichern",
  gpoDeploymentWindowsCep: "Verteilung per GPO & Windows-CEP/CES-Endpunkte",
  powershellPackageAutomaticallyPublishes:
    "Das PowerShell-Paket veröffentlicht automatisch die Root- & Issuing-Sub-CA in NTAuthCertificates im Active Directory und richtet das Computer-/User-Auto-Enrollment über Port 8445 ein.",
  urlCopied: "URL kopiert.",
  downloadDeployAutocertgpoPs1: "Deploy-AutoCertGPO.ps1 herunterladen",
  firewallHintWinCa: "Windows-CA Port :8445 ({state})",
  moduleEnabledToast: "Windows-CA-Modul eingeschaltet.",
  moduleDisabledToast: "Windows-CA-Modul ausgeschaltet.",
  disableConfirmTitle: "Windows-CA-Modul ausschalten?",
  disableConfirmText:
    "Domänencomputer erhalten über Auto-Enrollment keine neuen Zertifikate mehr, bis das Modul wieder eingeschaltet ist.",
} as const;
