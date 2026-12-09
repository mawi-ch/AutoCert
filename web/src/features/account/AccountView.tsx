import React, { useState } from "react";
import { CopyButton } from "../../components/CopyButton";
import QRCode from "qrcode";
import { useI18n } from "../../i18n";
import { KeyRound } from "lucide-react";
import { apiRequest, adoptSessionToken } from "../../api";
import { useApp } from "../../app/AppContext";
import { PasswordConfirmFields } from "../../components/PasswordConfirmFields";
import { secretInputProps } from "../../lib/noAutofill";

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
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      {me.restriction ? (
        <div
          role="alert"
          className="lg:col-span-2 p-4 rounded-2xl border border-amber-500 bg-amber-50 dark:bg-amber-950 text-sm font-medium text-amber-900 dark:text-amber-100"
        >
          {me.restriction === "password_change"
            ? t("account.restrictedPasswordChange")
            : t("account.restrictedMfaSetup")}
        </div>
      ) : (
        !me.totp_enabled && (
          <div
            role="status"
            className="lg:col-span-2 p-4 rounded-2xl border border-sky-500 bg-sky-50 dark:bg-sky-950 text-sm text-sky-900 dark:text-sky-100"
          >
            {t("account.mfaRecommended")}
          </div>
        )
      )}
      {recoveryCodes.length > 0 && (
        <div className="lg:col-span-2 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-emerald-500/40">
          <h3 className="text-lg font-bold mb-1">{t("account.recoveryCodesTitle")}</h3>
          <p className="text-xs text-slate-400 mb-4">{t("account.recoveryCodesHint")}</p>
          <ul className="grid grid-cols-2 sm:grid-cols-5 gap-2 mb-4 font-mono text-sm">
            {recoveryCodes.map((c) => (
              <li key={c} className="p-2 rounded bg-slate-100 dark:bg-slate-950 text-center">
                {c}
              </li>
            ))}
          </ul>
          <div className="flex gap-3">
            <CopyButton
              text={recoveryCodes.join("\n")}
              label={t("account.recoveryCodesCopy")}
              className="px-4 py-2 rounded-xl text-sm"
            />
            <button
              type="button"
              onClick={() => setRecoveryCodes([])}
              className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold cursor-pointer"
            >
              {t("account.recoveryCodesDone")}
            </button>
          </div>
        </div>
      )}
      <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
        <h3 className="text-lg font-bold mb-1 flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-sky-400" /> {t("account.changePassword")}
        </h3>
        <p className="text-xs text-slate-400 mb-4">{t("account.hashedUsingArgon2id64")}</p>
        <form onSubmit={handleChangePassword} className="space-y-3">
          <input
            type="password"
            {...secretInputProps}
            placeholder={t("account.currentPassword")}
            value={oldPassword}
            onChange={(e) => setOldPassword(e.target.value)}
            required
            className="w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
          />
          <PasswordConfirmFields
            minLength={10}
            placeholder={t("account.newPasswordMin10")}
            value={newPassword}
            onChange={setNewPassword}
            className="px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
          />
          <button
            type="submit"
            disabled={busy}
            className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
          >
            {t("account.savePassword")}
          </button>
        </form>
      </div>

      <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
        <h3 className="text-lg font-bold mb-1">{t("account.twoFactorAuthenticationTotp")}</h3>
        <p className="text-xs text-slate-400 mb-4">
          {t("account.currentStatus")}{" "}
          <strong className={me.totp_enabled ? "text-emerald-400" : "text-amber-400"}>
            {me.totp_enabled ? t("account.enabledRfc6238") : t("account.enabledYet")}
          </strong>
        </p>

        {!mfaQRDataUrl ? (
          <button
            onClick={handleStartMFASetup}
            disabled={busy}
            className="py-2.5 px-4 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold cursor-pointer"
          >
            {me.totp_enabled ? t("account.configureNewTotpDevice") : t("account.generateTotpQrCode")}
          </button>
        ) : (
          <form onSubmit={handleConfirmMFA} className="space-y-4">
            <div className="flex items-center gap-4">
              <img src={mfaQRDataUrl} alt={t("account.totpQrCode")} className="w-36 h-36 rounded-xl bg-white p-2" />
              <div className="text-xs space-y-2">
                <p className="text-slate-300">{t("account.scanQrCodeBitwarden")}</p>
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
                className="flex-1 px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm tracking-widest"
              />
              <button
                type="submit"
                disabled={busy}
                className="px-5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold cursor-pointer"
              >
                {t("account.enableMfa")}
              </button>
            </div>
          </form>
        )}
        {me.totp_enabled && !mfaQRDataUrl && (
          <div className="mt-5 pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
            <p className="text-xs text-slate-400">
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
                className="flex-1 min-w-0 px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
              <button
                type="button"
                onClick={handleRegenerateCodes}
                disabled={busy || !regenPassword}
                className="px-4 py-2 rounded-xl border border-slate-300 dark:border-slate-700 text-sm cursor-pointer"
              >
                {t("account.recoveryCodesRegenerate")}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
