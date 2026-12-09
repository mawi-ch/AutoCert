import type { Messages } from "../../types";

const login: Messages["login"] = {
  successfullySignedAutocert: "Successfully signed in to AutoCert.",
  enterprisePkiAcmeAutomation: "Enterprise PKI & ACME Automation",
  usernameUpn: "Username / UPN",
  password: "Password",
  disclaimer:
    "Alpha software, many functions have not been tested. Provided as is under the Apache License 2.0; to the extent permitted by law, all liability is excluded.",
  authenticatorTotpCode: "Authenticator / TOTP Code",
  ifEnabled: "(if enabled)",
  signingIn: "Signing in...",
  signSecurely: "Sign In Securely",
  isolatedListeners8443: "5 isolated listeners",
  securityFeatures: "Argon2id · MFA · audit chain",
  adHint: "Active Directory accounts: user name or UPN (suffix @{suffix} is added) and domain password.",
  signInMicrosoft: "Sign in with Microsoft",
  ssoFailed: "Sign-in with Microsoft failed. Does an AutoCert user exist for your account?",
};

export default login;
