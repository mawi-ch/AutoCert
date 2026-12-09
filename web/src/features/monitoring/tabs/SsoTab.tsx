import React, { useState } from "react";
import { apiRequest } from "../../../api";
import { useI18n } from "../../../i18n";
import { useMonitoringCtx } from "../MonitoringContext";
import { secretInputProps } from "../../../lib/noAutofill";
import { Field } from "../../../components/Field";

export function SsoTab() {
  const { t } = useI18n();
  const { isSuperAdmin, tenants, onFirewallChange, pushToast, busy, setBusy, sso, setSso } = useMonitoringCtx();
  const [adTestUser, setAdTestUser] = useState("");
  const [adTestPass, setAdTestPass] = useState("");
  async function handleSaveSSO(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await apiRequest("/api/v1/auth/sso/config", {
        method: "PUT",
        body: sso,
      });
      pushToast("ok", t("monitoring.adLdapsEntraId"));
      onFirewallChange?.(t("monitoring.firewallHintSso"));
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleTestAD() {
    setBusy(true);
    try {
      const res = await apiRequest<{ message: string }>("/api/v1/auth/sso/test-ad", {
        method: "POST",
        body: {
          ldaps_host_port: sso.ad_ldaps_host_port,
          username: adTestUser,
          password: adTestPass,
          insecure_skip_tls: sso.ad_insecure_skip_tls,
        },
      });
      pushToast("ok", res.message || t("monitoring.adLdapsTestOk"));
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      {isSuperAdmin && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <p role="note" className="lg:col-span-2 p-4 rounded-2xl border border-sky-500 bg-sky-50 dark:bg-sky-950 text-sm text-sky-900 dark:text-sky-100">
            {t("monitoring.ssoNotice")}
          </p>
          <form
            onSubmit={handleSaveSSO}
            className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4"
          >
            <h3 className="text-base font-bold">Active Directory (LDAPS Port 636)</h3>
            <label className="flex items-center gap-2 text-xs font-medium cursor-pointer">
              <input
                type="checkbox"
                checked={sso.ad_enabled}
                onChange={(e) => setSso({ ...sso, ad_enabled: e.target.checked })}
              />
              {t("monitoring.enableAdLdapsSign")}
            </label>
            <Field label={t("monitoring.adLdapsHostLabel")}>
              <input
                placeholder={t("common.ldapsHostPortE")}
                value={sso.ad_ldaps_host_port}
                onChange={(e) => setSso({ ...sso, ad_ldaps_host_port: e.target.value })}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
            </Field>
            <Field label={t("monitoring.adDomainSuffixLabel")}>
              <input
                placeholder={t("monitoring.defaultUpnDomainSuffix")}
                value={sso.ad_domain_suffix}
                onChange={(e) => setSso({ ...sso, ad_domain_suffix: e.target.value })}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
            </Field>
            <div className="grid grid-cols-2 gap-3">
              <Field label={t("monitoring.defaultTenantLabel")}>
                <select
                  value={sso.ad_default_tenant_id}
                  onChange={(e) => setSso({ ...sso, ad_default_tenant_id: e.target.value })}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  <option value="">{t("monitoring.defaultTenant")}</option>
                  {tenants.map((ten) => (
                    <option key={ten.id} value={ten.id}>
                      {ten.name}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label={t("monitoring.defaultRoleLabel")}>
                <select
                  value={sso.ad_default_role}
                  onChange={(e) => setSso({ ...sso, ad_default_role: e.target.value })}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  <option value="TenantAuditor">{t("monitoring.tenantauditorReadOnly")}</option>
                  <option value="DeployOperator">DeployOperator</option>
                  <option value="PKIOperator">PKIOperator</option>
                  <option value="TenantAdmin">TenantAdmin</option>
                </select>
              </Field>
            </div>

            <hr className="border-slate-200 dark:border-slate-800" />

            <h3 className="text-base font-bold">Microsoft Entra ID (OIDC + PKCE S256)</h3>
            <label className="flex items-center gap-2 text-xs font-medium cursor-pointer">
              <input
                type="checkbox"
                checked={sso.entra_enabled}
                onChange={(e) => setSso({ ...sso, entra_enabled: e.target.checked })}
              />
              {t("monitoring.enableMicrosoftEntraId")}
            </label>
            <Field label={t("monitoring.entraTenantIdLabel")}>
              <input
                placeholder="Entra Directory (Tenant) ID"
                value={sso.entra_tenant_id}
                onChange={(e) => setSso({ ...sso, entra_tenant_id: e.target.value })}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
            </Field>
            <Field label={t("monitoring.entraClientIdLabel")}>
              <input
                placeholder="Application (Client) ID"
                value={sso.entra_client_id}
                onChange={(e) => setSso({ ...sso, entra_client_id: e.target.value })}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
            </Field>
            <Field label={t("monitoring.clientSecret")}>
              <input
                type="password" {...secretInputProps}
                placeholder={t("monitoring.clientSecretOptionalPublic")}
                value={sso.entra_client_secret || ""}
                onChange={(e) => setSso({ ...sso, entra_client_secret: e.target.value })}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
            </Field>
            <Field label={t("monitoring.entraRedirectUrlLabel")}>
              <input
                placeholder={t("monitoring.redirectUrlEG")}
                value={sso.entra_redirect_url}
                onChange={(e) => setSso({ ...sso, entra_redirect_url: e.target.value })}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
            </Field>

            <button
              type="submit"
              disabled={busy}
              className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
            >
              {t("monitoring.saveSsoConfiguration")}
            </button>
          </form>

          <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4 h-fit">
            <h3 className="text-base font-bold">{t("monitoring.adLdapsConnectionTest")}</h3>
            <p className="text-xs text-slate-600 dark:text-slate-400">{t("monitoring.testsTls12")}</p>
            <Field label={t("monitoring.adTestUserLabel")}>
              <input
                placeholder={t("monitoring.testUserUpnE")}
                value={adTestUser}
                onChange={(e) => setAdTestUser(e.target.value)}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
            </Field>
            <Field label={t("monitoring.testPassword")}>
              <input
                type="password" {...secretInputProps}
                placeholder={t("monitoring.testPassword")}
                value={adTestPass}
                onChange={(e) => setAdTestPass(e.target.value)}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
            </Field>
            <button
              type="button"
              onClick={handleTestAD}
              disabled={busy || !sso.ad_ldaps_host_port}
              className="w-full py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
            >
              {t("monitoring.testAdLdapsBind")}
            </button>
          </div>
        </div>
      )}
    </>
  );
}
