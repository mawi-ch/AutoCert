export const de = {
  app: {
    subtitle: "Zero-Inbound PKI Suite",
    helpChangelog: "Hilfe & Changelog",
    refresh: "Daten aktualisieren",
    tenant: "Mandant:",
    systemStatus: "Systemstatus",
    activeVersion: "Aktive Version:",
    fourPortIsolation: "4-Port-Isolation aktiv · Zero-Inbound",
    logout: "Abmelden",
  },
  login: {
    title: "Zero-Inbound PKI & Zertifikats-Orchestrierung",
    subtitle: "Mandantenfähig · Hardware-/Software-CA · Enterprise Audit",
    username: "Benutzername",
    password: "Passwort",
    totp: "TOTP-Code (falls MFA aktiv)",
    submit: "Sicher anmelden",
    signingIn: "Anmeldung läuft…",
  },
  common: {
    save: "Speichern",
    create: "Erstellen",
    delete: "Löschen",
    cancel: "Abbrechen",
    active: "Aktiv",
    disabled: "Deaktiviert",
    loading: "Lädt…",
    noData: "Keine Einträge vorhanden.",
  },
} as const;

export type LocaleMessages = {
  [K in keyof typeof de]: {
    [P in keyof (typeof de)[K]]: string;
  };
};
