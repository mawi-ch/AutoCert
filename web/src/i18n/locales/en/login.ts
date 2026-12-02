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
  isolatedListeners8443: "5 isolated listeners",
  postgresql17RlsReady: "Argon2id · MFA · audit chain",
};

export default login;
