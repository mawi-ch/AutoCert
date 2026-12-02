import React, { useState } from "react";
import QRCode from "qrcode";
import { useI18n } from "../../i18n";
import { KeyRound } from "lucide-react";
import { apiRequest, adoptSessionToken } from "../../api";
import { useApp } from "../../app/AppContext";

export function AccountView() {
  const { t } = useI18n();
  const { token, me, busy, setBusy, pushToast, bootstrapSession } = useApp();
  // Forms: Account & MFA
  const [oldPassword, setOldPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [mfaSecret, setMfaSecret] = useState("");
  const [mfaQRDataUrl, setMfaQRDataUrl] = useState("");
  const [mfaCode, setMfaCode] = useState("");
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
      const dataUrl = await QRCode.toDataURL(out.otpauth_uri, { width: 220, margin: 1 });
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
      const out = await apiRequest<{ token?: string }>("/api/v1/auth/mfa/enable", {
        method: "POST",
        body: { secret: mfaSecret, code: mfaCode },
      });
      adoptSessionToken(out.token);
      setMfaSecret("");
      setMfaQRDataUrl("");
      setMfaCode("");
      pushToast("ok", t("account.totpTwoFactorAuthentication"));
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
      <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
        <h3 className="text-lg font-bold mb-1 flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-sky-400" /> {t("account.changePassword")}
        </h3>
        <p className="text-xs text-slate-400 mb-4">{t("account.hashedUsingArgon2id64")}</p>
        <form onSubmit={handleChangePassword} className="space-y-3">
          <input
            type="password"
            placeholder={t("account.currentPassword")}
            value={oldPassword}
            onChange={(e) => setOldPassword(e.target.value)}
            required
            className="w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
          />
          <input
            type="password"
            minLength={10}
            placeholder={t("account.newPasswordMin10")}
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            required
            className="w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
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
      </div>
    </div>
  );
}
