import React, { useState } from "react";
import { CopyButton } from "../../components/CopyButton";
import QRCode from "qrcode";
import { useI18n } from "../../i18n";
import { KeyRound, UserCog } from "lucide-react";
import { apiRequest, adoptSessionToken } from "../../api";
import { useApp } from "../../app/AppContext";
import { PasswordConfirmFields } from "../../components/PasswordConfirmFields";
import { secretInputProps } from "../../lib/noAutofill";
import { Button } from "../../components/ui/Button";
import { Section } from "../../components/ui/Section";
import { PageHeader } from "../../components/ui/PageHeader";
import { Field } from "../../components/Field";
import { fieldInput } from "../../components/ui/Steps";

export function AccountView() {
  const { t } = useI18n();
  const { token, me, busy, setBusy, pushToast, bootstrapSession } = useApp();
  // Forms: Account & MFA
  const [oldPassword, setOldPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [mfaSecret, setMfaSecret] = useState("");
  const [mfaQRDataUrl, setMfaQRDataUrl] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [regenPassword, setRegenPassword] = useState("");
  async function handleChangePassword(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const out = await apiRequest<{ token?: string }>("/api/v1/auth/change-password", {
        method: "POST",
        body: { current_password: oldPassword, new_password: newPassword },
      });
      adoptSessionToken(out.token);
      setOldPassword("");
      setNewPassword("");
      pushToast("ok", t("account.passwordUpdatedSuccessfullyArgon2id"));
      await bootstrapSession(out.token ?? token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleStartMFASetup() {
    setBusy(true);
    try {
      const out = await apiRequest<{ secret: string; otpauth_uri: string }>("/api/v1/auth/mfa/setup", {
        method: "POST",
      });
      setMfaSecret(out.secret);
      const dataUrl = await QRCode.toDataURL(out.otpauth_uri, {
        width: 220,
        margin: 1,
      });
      setMfaQRDataUrl(dataUrl);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleConfirmMFA(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const out = await apiRequest<{
        token?: string;
        recovery_codes?: string[];
      }>("/api/v1/auth/mfa/enable", {
        method: "POST",
        body: { code: mfaCode },
      });
      adoptSessionToken(out.token);
      setMfaSecret("");
      setMfaQRDataUrl("");
      setMfaCode("");
      setRecoveryCodes(out.recovery_codes ?? []);
      pushToast("ok", t("account.totpTwoFactorAuthentication"));
      await bootstrapSession(out.token ?? token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleRegenerateCodes() {
    const pw = regenPassword;
    if (!pw) return;
    setBusy(true);
    try {
      const out = await apiRequest<{ recovery_codes?: string[] }>("/api/v1/auth/mfa/recovery-codes", {
        method: "POST",
        body: { current_password: pw },
      });
      setRecoveryCodes(out.recovery_codes ?? []);
      setRegenPassword("");
      await bootstrapSession(token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  if (!me) return null;
  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-start">
      <div className="lg:col-span-2">
        <PageHeader icon={<UserCog />} title={t("app.accountMfa")} />
      </div>
      {me.restriction ? (
        <div
          role="alert"
          className="lg:col-span-2 p-4 rounded-xl border border-amber-500 bg-amber-50 dark:bg-amber-950 text-sm font-medium text-amber-900 dark:text-amber-100"
        >
          {me.restriction === "password_change"
            ? t("account.restrictedPasswordChange")
            : t("account.restrictedMfaSetup")}
        </div>
      ) : (
        !me.totp_enabled && (
          <div
            role="status"
            className="lg:col-span-2 p-4 rounded-xl border border-accent-ink/30 bg-accent-soft text-sm text-ink"
          >
            {t("account.mfaRecommended")}
          </div>
        )
      )}
      {recoveryCodes.length > 0 && (
        <Section className="lg:col-span-2" title={t("account.recoveryCodesTitle")} hint={t("account.recoveryCodesHint")}>
          <ul className="grid grid-cols-2 sm:grid-cols-5 gap-2 font-mono text-sm">
            {recoveryCodes.map((c) => (
              <li key={c} className="p-2 rounded bg-inset text-center">
                {c}
              </li>
            ))}
          </ul>
          <div className="flex gap-3">
            <CopyButton
              text={recoveryCodes.join("\n")}
              label={t("account.recoveryCodesCopy")}
              className="h-9 px-4 rounded-lg text-sm"
            />
            <Button variant="primary" onClick={() => setRecoveryCodes([])}>
              {t("account.recoveryCodesDone")}
            </Button>
          </div>
        </Section>
      )}
      <Section
        title={
          <>
            <KeyRound className="w-4 h-4 text-accent-ink" aria-hidden="true" /> {t("account.changePassword")}
          </>
        }
        hint={t("account.hashedUsingArgon2id64")}
      >
        <form onSubmit={handleChangePassword} className="space-y-3">
          <Field label={t("account.currentPassword")}>
            <input
              type="password"
              {...secretInputProps}
              value={oldPassword}
              onChange={(e) => setOldPassword(e.target.value)}
              required
              className={fieldInput}
            />
          </Field>
          <div className="text-xs font-medium">
            <span className="block mb-1">{t("account.newPasswordMin10")}</span>
            <PasswordConfirmFields
              minLength={10}
              placeholder={t("account.newPasswordMin10")}
              value={newPassword}
              onChange={setNewPassword}
              className={fieldInput}
            />
          </div>
          <div className="flex justify-end">
            <Button variant="primary" type="submit" disabled={busy}>
              {t("account.savePassword")}
            </Button>
          </div>
        </form>
      </Section>

      <Section
        title={t("account.twoFactorAuthenticationTotp")}
        hint={
          <>
            {t("account.currentStatus")}{" "}
            <strong className={me.totp_enabled ? "text-emerald-700 dark:text-emerald-400" : "text-amber-700 dark:text-amber-400"}>
              {me.totp_enabled ? t("account.enabledRfc6238") : t("account.enabledYet")}
            </strong>
          </>
        }
      >

        {!mfaQRDataUrl ? (
          <Button variant={me.totp_enabled ? "secondary" : "primary"} onClick={handleStartMFASetup} disabled={busy}>
            {me.totp_enabled ? t("account.configureNewTotpDevice") : t("account.generateTotpQrCode")}
          </Button>
        ) : (
          <form onSubmit={handleConfirmMFA} className="space-y-4">
            <div className="flex items-center gap-4">
              <img src={mfaQRDataUrl} alt={t("account.totpQrCode")} className="w-36 h-36 rounded-xl bg-white p-2" />
              <div className="text-xs space-y-2">
                <p className="text-ink-muted">{t("account.scanQrCodeBitwarden")}</p>
                <code className="block p-2 rounded bg-slate-950 text-sky-300 break-all">{mfaSecret}</code>
              </div>
            </div>
            <div className="flex gap-3">
              <input
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                maxLength={6}
                placeholder={t("account.n6DigitCode")}
                required
                aria-label={t("account.n6DigitCode")}
                className={`${fieldInput} flex-1 tracking-widest`}
              />
              <Button variant="primary" type="submit" disabled={busy}>
                {t("account.enableMfa")}
              </Button>
            </div>
          </form>
        )}
        {me.totp_enabled && !mfaQRDataUrl && (
          <div className="pt-4 border-t border-line space-y-3">
            <p className="text-xs text-ink-faint">
              {t("account.recoveryCodesLeft", {
                count: me.recovery_codes_left ?? 0,
              })}
            </p>
            <div className="flex gap-3">
              <input
                type="password"
                {...secretInputProps}
                value={regenPassword}
                onChange={(e) => setRegenPassword(e.target.value)}
                placeholder={t("account.currentPassword")}
                aria-label={t("account.currentPassword")}
                className={`${fieldInput} flex-1`}
              />
              <Button onClick={handleRegenerateCodes} disabled={busy || !regenPassword}>
                {t("account.recoveryCodesRegenerate")}
              </Button>
            </div>
          </div>
        )}
      </Section>
    </div>
  );
}
