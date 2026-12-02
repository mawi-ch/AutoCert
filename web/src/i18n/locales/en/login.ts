import type { Messages } from "../../types";

const login: Messages["login"] = {
  successfullySignedAutocert: "Successfully signed in to AutoCert.",
  enterprisePkiAcmeAutomation: "Enterprise PKI & ACME Automation",
  usernameUpn: "Username / UPN",
  password: "Password",
  authenticatorTotpCode: "Authenticator / TOTP Code",
  ifEnabled: "(if enabled)",
  signingIn: "Signing in...",
  signSecurely: "Sign In Securely",
  isolatedListeners8443: "Isolated listeners (:8443)",
  postgresql17RlsReady: "PostgreSQL 17 RLS ready",
};

export default login;
