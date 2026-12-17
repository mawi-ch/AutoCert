import React, { useEffect, useState } from "react";
import { AlertTriangle, Shield } from "lucide-react";
import { apiRequest } from "../../api";
import { useApp } from "../../app/AppContext";
import { nextLang, useI18n } from "../../i18n";

const inputClass =
  "w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-sm text-white focus:outline-none focus:border-accent-ink";

/** Sign-in page (user name, password, optionally TOTP). After success `useAppState` takes over the token and loads the data. */
export function LoginView() {
  const { t, lang, setLang } = useI18n();
  const { busy, setBusy, loginError, setLoginError, setToken, pushToast, toasts } = useApp();
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [sso, setSso] = useState<{ ad_enabled: boolean; ad_domain_suffix: string; entra_enabled: boolean } | null>(null);

  function finishLogin(token: string) {
    sessionStorage.setItem("autocert_token", token);
    setPassword("");
    setTotp("");
    setToken(token);
    pushToast("ok", t("login.successfullySignedAutocert"));
  }

  useEffect(() => {
    apiRequest<{ ad_enabled: boolean; ad_domain_suffix: string; entra_enabled: boolean }>("/api/v1/auth/sso/providers")
      .then(setSso)
      .catch(() => setSso(null));
    // Return from Microsoft: exchange #/sso/<one-time code> for the session token (the token is never in the URL).
    const m = window.location.hash.match(/^#\/sso\/([^/]+)$/);
    if (!m) return;
    history.replaceState(null, "", "#/");
    if (m[1] === "error") {
      setLoginError(t("login.ssoFailed"));
      return;
    }
    apiRequest<{ token: string }>("/api/v1/auth/sso/exchange", { method: "POST", body: { code: m[1] } })
      .then((res) => finishLogin(res.token))
      .catch((err) => setLoginError((err as Error).message));
  }, []);

  async function loginWithMicrosoft() {
    setLoginError("");
    try {
      const res = await apiRequest<{ auth_url: string }>("/api/v1/auth/entra/login");
      window.location.href = res.auth_url;
    } catch (err) {
      setLoginError((err as Error).message);
    }
  }

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setLoginError("");
    setBusy(true);
    try {
      const res = await apiRequest<{ token: string }>("/api/v1/auth/login", {
        method: "POST",
        body: { username, password, totp_code: totp },
      });
      finishLogin(res.token);
    } catch (err) {
      setLoginError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="min-h-screen flex items-center justify-center p-4 sm:p-6 bg-slate-950 text-slate-100 relative overflow-hidden">
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,_var(--tw-gradient-stops))] from-sky-900/25 via-slate-950 to-slate-950 pointer-events-none" />
      <div className="w-full max-w-md relative z-10 bg-slate-900/90 backdrop-blur-xl border border-slate-800 rounded-xl shadow-2xl p-6 sm:p-8">
        <div className="flex items-center justify-between gap-3 mb-6">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-11 h-11 shrink-0 rounded-xl bg-accent-soft border border-accent-ink/30 flex items-center justify-center text-accent-ink">
              <Shield className="w-6 h-6" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <h1 className="text-xl font-bold tracking-tight text-white">AutoCert</h1>
              <p className="text-xs text-ink-faint">{t("login.enterprisePkiAcmeAutomation")}</p>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setLang(nextLang(lang))}
              aria-label={t("app.switchLanguage")}
              className="px-2 py-1 text-xs font-semibold rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer"
            >
              {lang.toUpperCase()}
            </button>
            <span className="whitespace-nowrap px-2.5 py-1 text-xs font-semibold rounded-full bg-amber-500/25 text-amber-200 border border-amber-400/40">
              v{__APP_VERSION__}
            </span>
          </div>
        </div>

        {loginError && (
          <div
            role="alert"
            className="mb-5 p-3.5 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-300 text-sm flex items-start gap-2.5"
          >
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
            <span>{loginError}</span>
          </div>
        )}

        <form onSubmit={handleLogin} className="space-y-4">
          <div>
            <label htmlFor="login-user" className="block text-xs font-medium text-slate-300 mb-1.5">
              {t("login.usernameUpn")}
            </label>
            <input
              id="login-user"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              required
              autoFocus
              aria-describedby={sso?.ad_enabled ? "login-ad-hint" : undefined}
              className={inputClass}
            />
            {sso?.ad_enabled && (
              <p id="login-ad-hint" className="mt-1 text-[11px] text-ink-faint">
                {t("login.adHint", { suffix: sso.ad_domain_suffix || "…" })}
              </p>
            )}
          </div>
          <div>
            <label htmlFor="login-pass" className="block text-xs font-medium text-slate-300 mb-1.5">
              {t("login.password")}
            </label>
            <input
              id="login-pass"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              required
              placeholder="••••••••••••"
              className={inputClass}
            />
          </div>
          <div>
            <label htmlFor="login-totp" className="block text-xs font-medium text-slate-300 mb-1.5">
              {t("login.authenticatorTotpCode")} <span className="text-ink-faint">{t("login.ifEnabled")}</span>
            </label>
            <input
              id="login-totp"
              value={totp}
              onChange={(e) => setTotp(e.target.value)}
              autoComplete="one-time-code"
              inputMode="numeric"
              maxLength={6}
              placeholder="123456"
              className={`${inputClass} tracking-widest`}
            />
          </div>
          <button
            type="submit"
            disabled={busy}
            className="w-full py-2.5 px-4 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-50 text-white font-semibold text-sm transition cursor-pointer shadow-lg shadow-sky-900/30"
          >
            {busy ? t("login.signingIn") : t("login.signSecurely")}
          </button>
        </form>

        {sso?.entra_enabled && (
          <button
            type="button"
            onClick={loginWithMicrosoft}
            className="mt-3 w-full py-2.5 px-4 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white font-semibold text-sm cursor-pointer"
          >
            {t("login.signInMicrosoft")}
          </button>
        )}

        <div className="mt-6 pt-5 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-xs text-ink-faint">
          <span>{t("login.isolatedListeners8443")}</span>
          <span>{t("login.securityFeatures")}</span>
        </div>
        <p className="mt-3 text-[11px] leading-snug text-ink-faint break-words">{t("login.disclaimer")}</p>
      </div>
      {toasts.length > 0 && (
        <div className="sr-only" aria-live="polite">
          {toasts.map((x) => x.text).join(" ")}
        </div>
      )}
    </main>
  );
}
