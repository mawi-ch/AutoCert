import React, { useState } from "react";
import { apiRequest } from "../../../api";
import { useI18n } from "../../../i18n";
import { useMonitoringCtx } from "../MonitoringContext";
import { secretInputProps } from "../../../lib/noAutofill";
import { Field } from "../../../components/Field";
import { Button } from "../../../components/ui/Button";
import { Section } from "../../../components/ui/Section";
import { fieldInput } from "../../../components/ui/Steps";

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
        <form onSubmit={handleSaveSSO} className="space-y-4">
          <p role="note" className="p-4 rounded-xl border border-accent-ink/30 bg-accent-soft text-sm text-ink">
            {t("monitoring.ssoNotice")}
          </p>
          <div className="space-y-4">
          <Section title="Active Directory (LDAPS Port 636)">
            <label className="flex items-center gap-2 text-xs font-medium cursor-pointer">
              <input
                type="checkbox"
                checked={sso.ad_enabled}
                onChange={(e) => setSso({ ...sso, ad_enabled: e.target.checked })}
              />
              {t("monitoring.enableAdLdapsSign")}
            </label>
            <div className="grid gap-3 md:grid-cols-2">
            <Field label={t("monitoring.adLdapsHostLabel")}>
              <input
                placeholder={t("common.ldapsHostPortE")}
                value={sso.ad_ldaps_host_port}
                onChange={(e) => setSso({ ...sso, ad_ldaps_host_port: e.target.value })}
                className={fieldInput}
              />
            </Field>
            <Field label={t("monitoring.adDomainSuffixLabel")}>
              <input
                placeholder={t("monitoring.defaultUpnDomainSuffix")}
                value={sso.ad_domain_suffix}
                onChange={(e) => setSso({ ...sso, ad_domain_suffix: e.target.value })}
                className={fieldInput}
              />
            </Field>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <Field label={t("monitoring.defaultTenantLabel")}>
                <select
                  value={sso.ad_default_tenant_id}
                  onChange={(e) => setSso({ ...sso, ad_default_tenant_id: e.target.value })}
                  className={fieldInput}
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
                  className={fieldInput}
                >
                  <option value="TenantAuditor">{t("monitoring.tenantauditorReadOnly")}</option>
                  <option value="DeployOperator">DeployOperator</option>
                  <option value="PKIOperator">PKIOperator</option>
                  <option value="TenantAdmin">TenantAdmin</option>
                </select>
              </Field>
            </div>

            <div className="pt-4 border-t border-line space-y-3">
              <h4 className="text-xs font-semibold">{t("monitoring.adLdapsConnectionTest")}</h4>
              <p className="text-xs text-ink-muted">{t("monitoring.testsTls12")}</p>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Field label={t("monitoring.adTestUserLabel")}>
                  <input
                    placeholder={t("monitoring.testUserUpnE")}
                    value={adTestUser}
                    onChange={(e) => setAdTestUser(e.target.value)}
                    className={fieldInput}
                  />
                </Field>
                <Field label={t("monitoring.testPassword")}>
                  <input
                    type="password" {...secretInputProps}
                    value={adTestPass}
                    onChange={(e) => setAdTestPass(e.target.value)}
                    className={fieldInput}
                  />
                </Field>
              </div>
              <div className="flex justify-end">
                <Button variant="secondary" type="button" onClick={handleTestAD} disabled={busy || !sso.ad_ldaps_host_port}>
                  {t("monitoring.testAdLdapsBind")}
                </Button>
              </div>
            </div>
          </Section>

          <Section title="Microsoft Entra ID (OIDC + PKCE S256)">
            <label className="flex items-center gap-2 text-xs font-medium cursor-pointer">
              <input
                type="checkbox"
                checked={sso.entra_enabled}
                onChange={(e) => setSso({ ...sso, entra_enabled: e.target.checked })}
              />
              {t("monitoring.enableMicrosoftEntraId")}
            </label>
            <div className="grid gap-3 md:grid-cols-2">
            <Field label={t("monitoring.entraTenantIdLabel")}>
              <input
                placeholder="Entra Directory (Tenant) ID"
                value={sso.entra_tenant_id}
                onChange={(e) => setSso({ ...sso, entra_tenant_id: e.target.value })}
                className={fieldInput}
              />
            </Field>
            <Field label={t("monitoring.entraClientIdLabel")}>
              <input
                placeholder="Application (Client) ID"
                value={sso.entra_client_id}
                onChange={(e) => setSso({ ...sso, entra_client_id: e.target.value })}
                className={fieldInput}
              />
            </Field>
            <Field label={t("monitoring.clientSecret")}>
              <input
                type="password" {...secretInputProps}
                placeholder={t("monitoring.clientSecretOptionalPublic")}
                value={sso.entra_client_secret || ""}
                onChange={(e) => setSso({ ...sso, entra_client_secret: e.target.value })}
                className={fieldInput}
              />
            </Field>
            <Field label={t("monitoring.entraRedirectUrlLabel")}>
              <input
                placeholder={t("monitoring.redirectUrlEG")}
                value={sso.entra_redirect_url}
                onChange={(e) => setSso({ ...sso, entra_redirect_url: e.target.value })}
                className={fieldInput}
              />
            </Field>
            </div>

          </Section>
          </div>
          <div className="flex justify-end">
            <Button variant="primary" type="submit" disabled={busy}>
              {t("monitoring.saveSsoConfiguration")}
            </Button>
          </div>
        </form>
      )}
    </>
  );
}
