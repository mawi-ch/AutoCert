import type { Messages } from "../../types";

const account: Messages["account"] = {
  passwordUpdatedSuccessfullyArgon2id: "Password updated successfully with Argon2id.",
  totpTwoFactorAuthentication: "TOTP two-factor authentication is now active!",
  changePassword: "Change Password",
  hashedUsingArgon2id64: "Hashed using Argon2id (64 MB memory-hardness) and persisted immediately in PostgreSQL 17.",
  currentPassword: "Current Password",
  newPasswordMin10: "New Password (min. 10 characters)",
  savePassword: "Save Password",
  twoFactorAuthenticationTotp: "Two-Factor Authentication (TOTP)",
  currentStatus: "Current Status:",
  enabledRfc6238: "Enabled (RFC 6238)",
  enabledYet: "Not enabled yet",
  configureNewTotpDevice: "Configure New TOTP Device",
  generateTotpQrCode: "Generate TOTP QR Code",
  totpQrCode: "TOTP QR code",
  scanQrCodeBitwarden: "Scan the QR code with Bitwarden or Microsoft Authenticator and enter the 6-digit code to confirm:",
  n6DigitCode: "6-digit code",
  enableMfa: "Enable MFA",
  restrictedPasswordChange: "For security reasons you must set a new password first. All other areas stay locked until then.",
  restrictedMfaSetup: "Two-factor authentication (TOTP) is mandatory. Set it up now – other areas stay locked until then.",
  mfaRecommended: "Recommendation: enable two-factor authentication (TOTP) to better protect your account.",
  recoveryCodesTitle: "Recovery codes",
  recoveryCodesHint: "Store these codes safely. Each code works exactly once in place of the TOTP code. They are only shown now.",
  recoveryCodesLeft: "Recovery codes left: {count}",
  recoveryCodesRegenerate: "Generate new recovery codes",
  recoveryCodesDone: "I have saved the codes",
  recoveryCodesCopy: "Copy"
};

export default account;
