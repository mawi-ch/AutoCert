import React, { useState } from "react";
import { useI18n } from "../../i18n";
import { apiRequest, asArray, previewSlug, type Tenant } from "../../api";
import { useApp } from "../../app/AppContext";

export function TenantsView() {
  const { t } = useI18n();
  const {
    token,
    busy,
    setBusy,
    tenants,
    setTenants,
    selectedTenantId,
    setSelectedTenantId,
    pushToast,
    loadTenantScopedData,
    handleSelectTenant,
  } = useApp();
  // Forms: Tenant
  const [tName, setTName] = useState("");
  const [tSlug, setTSlug] = useState("");
  const [tSlugTouched, setTSlugTouched] = useState(false);
  const [tEmail, setTEmail] = useState("");
  async function handleCreateTenant(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const effectiveSlug = tSlugTouched && tSlug ? tSlug : previewSlug(tName);
      const created = await apiRequest<Tenant>("/api/v1/tenants", {
        method: "POST",
        body: { slug: effectiveSlug, name: tName, contact_email: tEmail },
      });
      setTName("");
      setTSlug("");
      setTSlugTouched(false);
      setTEmail("");
      pushToast("ok", t("tenants.tenantCreatedSuccessfully", { name: created.name, slug: created.slug }));
      const updated = asArray(await apiRequest<Tenant[]>("/api/v1/tenants"));
      setTenants(updated);
      setSelectedTenantId(created.id);
      sessionStorage.setItem("autocert_tenant", created.id);
      await loadTenantScopedData(created.id, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="grid grid-cols-1 lg:grid-cols-5 gap-6">
      <div className="lg:col-span-2 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
        <h3 className="text-lg font-bold mb-1">{t("tenants.createNewTenant")}</h3>
        <p className="text-xs text-slate-500 dark:text-slate-400 mb-5">{t("tenants.eachTenantReceivesDedicated")}</p>
        <form onSubmit={handleCreateTenant} className="space-y-4">
          <div>
            <label className="block text-xs font-medium mb-1">{t("tenants.companyTenantName")}</label>
            <input
              value={tName}
              onChange={(e) => {
                setTName(e.target.value);
                if (!tSlugTouched) setTSlug(previewSlug(e.target.value));
              }}
              required
              placeholder={t("tenants.eGExampleTech")}
              className="w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
            />
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">{t("tenants.technicalSlugUrlIdentifier")}</label>
            <input
              value={tSlug}
              onChange={(e) => {
                setTSlugTouched(true);
                setTSlug(previewSlug(e.target.value));
              }}
              required
              placeholder="muster-technik-ag"
              className="w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
            />
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">{t("tenants.contactEMail")}</label>
            <input
              type="email"
              value={tEmail}
              onChange={(e) => setTEmail(e.target.value)}
              required
              placeholder="it@muster-technik.ch"
              className="w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
            />
          </div>
          <button
            type="submit"
            disabled={busy}
            className="w-full py-2.5 px-4 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white font-semibold text-sm cursor-pointer"
          >
            {t("tenants.createTenantPostgresql")}
          </button>
        </form>
      </div>

      <div className="lg:col-span-3 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
        <h3 className="text-lg font-bold mb-4">
          {t("tenants.activeTenants")} ({tenants.length})
        </h3>
        <div className="space-y-3">
          {tenants.map((ten) => {
            const isSelected = ten.id === selectedTenantId;
            const isEncrypted = ten.wrapped_dek?.v === 1;
            return (
              <div
                key={ten.id}
                className={`p-4 rounded-xl border flex items-center justify-between gap-4 ${
                  isSelected
                    ? "bg-sky-500/10 border-sky-500/40"
                    : "bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800"
                }`}
              >
                <div>
                  <div className="font-semibold flex items-center gap-2">
                    {ten.name}
                    <code className="text-xs px-2 py-0.5 rounded bg-slate-200 dark:bg-slate-800 text-sky-400">
                      {ten.slug}
                    </code>
                  </div>
                  <div className="text-xs text-slate-500 mt-1">
                    {ten.contact_email} {t("tenants.dekStorage")}{" "}
                    <strong>{isEncrypted ? "AES-256-GCM (v=1)" : "Klartext in DB (v=0)"}</strong>
                  </div>
                </div>
                <button
                  onClick={() => handleSelectTenant(ten.id)}
                  className={`px-3 py-1.5 rounded-xl text-xs font-semibold cursor-pointer ${
                    isSelected
                      ? "bg-sky-600 text-white"
                      : "bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700"
                  }`}
                >
                  {isSelected ? t("tenants.selected") : t("tenants.select")}
                </button>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
