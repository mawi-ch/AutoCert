export default {
  targetSavedSecurely: 'Zielsystem "{targetName}" sicher gespeichert.',
  certificateAssignmentUpdated: "Zertifikatszuweisung aktualisiert.",
  deleteTarget: "Zielsystem löschen?",
  removedStoredCredentialsLost:
    "„{name}“ wird entfernt. Gespeicherte Zugangsdaten gehen verloren und das Zertifikat wird dort nicht mehr automatisch erneuert. Das Zertifikat auf dem Zielsystem selbst bleibt unverändert.",
  targetRemoved: "Zielsystem entfernt.",
  agentCreatedStartCommand:
    "Agent „{name}“ angelegt – Installationsskript bereit.",
  deleteAgent: "Agent löschen?",
  agentLongerSignTargets:
    "Der Agent „{name}“ kann sich danach nicht mehr anmelden; Zielsysteme, die über ihn laufen, erhalten keine Zertifikate mehr. Der Agent muss neu angelegt und installiert werden.",
  agentRemoved: "Agent entfernt.",
  targetConnectorsZeroInbound:
    "Zertifikate auf Firewalls, Server und Dienste verteilen – direkt oder über Agenten.",
  targetsRollout: "Zielsysteme",
  agentsSiteRelay: "Agenten",
  liveTlsScanner: "Einmal prüfen",
  connectNewTargetSystem: "Neues Zielsystem anbinden",
  firewallsHypervisors: "Appliances & Server",
  webCloud: "Web & Cloud",
  systemTemplate: "System-Vorlage *",
  eGFw01Pve01: "z. B. FW01 / pve01 / vCenter",
  connectionPath: "Verbindungsweg",
  directlyAutocertServerDirect: "Direkt vom AutoCert-Server (Direct Push)",
  viaSiteRelayAgent: "Über Site-Relay-Agent im anderen Netz (Segment, Filiale, VPN …)",
  executingAgent: "Ausführender Agent *",
  selectRegisteredAgent: "— Registrierten Agenten wählen —",
  assignedCertificateOptional: "Zugewiesenes Zertifikat (optional)",
  assignLaterTarget: "— Später im Zielsystem zuweisen —",
  saveTarget: "Zielsystem speichern",
  configuredTargetSystems: "Konfigurierte Zielsysteme",
  targetSystemConfiguredYet:
    "Noch kein Zielsystem angelegt. Wähle links z. B. FortiGate, Proxmox, VMware vCenter, NGINX oder Windows DC aus.",
  readyDeployedYet: "Bereit (noch nicht verteilt)",
  deployNow: "Jetzt verteilen",
  certificate: "Zertifikat:",
  assignCertificate: "— Bitte Zertifikat zuweisen —",
  howDoesAutocertAgent: "Wie funktioniert ein AutoCert-Agent?",
  zeroInboundPrincipleAgent:
    "Keine eingehenden Ports im Zielnetz: Der Agent baut ausschliesslich eine ausgehende mTLS-Verbindung zu AutoCert (:8446) auf.",
  outbound8446HttpsMtls: "Ausgehend :8446 HTTPS/mTLS",
  jobQueueVault: "Job-Queue & Vault",
  signedEncrypted: "Signiert & verschlüsselt",
  modeLocalServerAgent: "Modus A: Lokaler Server-Agent",
  runsDirectlyWindowsDc:
    "Läuft auf Windows (IIS, RDS, Exchange, NPS, DC) oder Linux",
  importsCertStoreReloads:
    "Importiert Cert in LocalMachine\\My & startet Dienst neu",
  modeBSiteRelay: "Modus B: Site-Relay (LAN-Proxy)",
  oneAgentPerRemote: "Ein Agent pro Netz oder Standort, auch ohne VPN",
  pushesInsideCustomerLan: "Verteilt im lokalen LAN an Appliances weiter",
  targetsCustomerLan: "Zielsysteme im anderen Netz",
  precompiledAutocertAgentBinaries: "Agent-Programm",
  inboundFirewallPortsRequired:
    "Im Zielnetz sind keine eingehenden Ports nötig – der Agent verbindet sich nur ausgehend über Port 8446.",
  oneClickAgentOnboarding: "1-Klick Agent-Onboarding",
  agentNameEG: "Agent-Name (z. B. DC01 Zürich oder Site-Relay Bern)",
  enableSiteRelayRuns:
    "Als Site-Relay aktivieren (führt FortiGate/NetScaler/AD-CRL lokal im anderen Netz aus)",
  mtlsClientCertificateIssuing: "Anmeldezertifikat des Agents ausstellen durch",
  selectCaAgentCertificate: "— CA für das Agent-Zertifikat wählen —",
  registerAgentGenerateStart: "Agent registrieren",
  registeredAgents: "Registrierte Agenten ({count})",
  agentRegisteredTenantYet: "Noch kein Agent in diesem Mandanten registriert.",
  liveTlsStarttlsLdaps: "Live-TLS / STARTTLS / LDAPS / RDP Scanner",
  checksRealTimeDelivered:
    "Prüft in Echtzeit das ausgelieferte Zertifikat, die Kette und die verbleibende Laufzeit eines Servers.",
  mailServerSmtpStarttls: "Mailserver SMTP + STARTTLS (25, 587)",
  microsoftRdpTerminalServer: "Microsoft RDP / Terminalserver TLS (3389)",
  checkEndpointLiveNow: "Endpunkt jetzt live prüfen",
  liveMeasurementResult: "Live-Messergebnis",
  clickCheckEndpointLive:
    "Klicke links auf „Endpunkt jetzt live prüfen“ (z. B.",
  deploymentTriggered: "Verteilung ausgelöst.",
  firewallHintTarget: "Zielsystem {name}",
  firewallHintAgent: "Agent {name}",
  addTarget: "Zielsystem hinzufügen",
  installTitle: "Agent „{name}“ registriert – so installierst du ihn",
  installStep1: "Programm herunterladen:",
  installStep2:
    "Installationsskript herunterladen und in denselben Ordner legen:",
  installStep3Win:
    "In diesem Ordner in einer PowerShell als Administrator ausführen:",
  installStep3Linux: "In diesem Ordner als root ausführen:",
  installDone:
    "Der Agent läuft danach als Dienst, startet mit dem Server neu und erscheint hier als online.",
  installKeyWarning:
    "Das Skript enthält den privaten Schlüssel des Agents – nach der Installation löschen.",
  installSingleFiles: "Einzelne Dateien für die manuelle Installation",
  lastSeen: "Zuletzt gesehen: {time}",
  mtlsValidUntil: "mTLS-Zertifikat gültig bis {date}",
  agentJobsOpen: "{count} Jobs offen",
  agentJobsFailed: "{count} Jobs fehlgeschlagen",
  agentOutdated: "Andere Version als der Server – Agent aktualisieren",
  noIssuingCa:
    "Ein Agent meldet sich mit einem Zertifikat an, das eine ausstellende Sub-CA erzeugt. Lege zuerst eine an.",
  noIssuingCaAction: "Sub-CA einrichten",
  noFittingAgent:
    "Für diese Vorlage gibt es noch keinen passenden Agent (gleiches Betriebssystem).",
  noRelayAgent: "Es gibt noch keinen Agent mit aktiviertem Site-Relay.",
  registerAgentNow: "Agent registrieren",
  dockerTitle: "Stattdessen als Docker-Container betreiben",
  dockerHint:
    "Für Site-Relay oder Dateiablage in eingebundene Ordner. Programmdatei und docker-compose.yml in einen Ordner legen und starten:",
  dockerLimits:
    "Im Container wirken Reload-Befehle nicht auf den Host, Windows-Rollen gehen nicht, und Updates erfolgen über eine neue Programmdatei. Details im Handbuch, Kapitel 5.",
  probeChainOk: "Kette gültig",
  probeChainFail: "Kette ungültig",
  probeHostOk: "Hostname passt",
  probeHostFail: "Hostname ungültig",
  pqcKex: "PQC: {kex}",
} as const;
