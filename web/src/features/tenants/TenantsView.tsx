import React, { useState } from "react";
import { useI18n } from "../../i18n";
import { apiRequest, asArray, previewSlug, type Tenant } from "../../api";
import { useApp } from "../../app/AppContext";
import { Plus } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { FormPanel, ListPanel, listRow } from "../../components/ui/ListPanel";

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
  const [showForm, setShowForm] = useState(false);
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
      setShowForm(false);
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
    <>
      <ListPanel
        title={t("tenants.activeTenants")}
        count={tenants.length}
        action={
          <Button variant="primary" size="sm" onClick={() => setShowForm(true)}>
            <Plus className="w-3.5 h-3.5" aria-hidden="true" /> {t("tenants.createNewTenant")}
          </Button>
        }
      >
        {tenants.map((ten) => {
          const isSelected = ten.id === selectedTenantId;
          const isEncrypted = ten.wrapped_dek?.v === 1;
          return (
            <li key={ten.id} className={`${listRow} flex flex-wrap items-center justify-between gap-3 ${isSelected ? "bg-accent-soft" : ""}`}>
              <div className="min-w-0">
                <div className="text-sm font-semibold flex flex-wrap items-center gap-2">
                  <span className="break-words">{ten.name}</span>
                  <code className="text-xs px-2 py-0.5 rounded bg-raised text-ink-muted">{ten.slug}</code>
                </div>
                <div className="text-xs text-ink-faint mt-1 break-words">
                  {ten.contact_email} {t("tenants.dekStorage")}{" "}
                  <strong>{isEncrypted ? "AES-256-GCM (v=1)" : t("tenants.plaintextDb")}</strong>
                </div>
              </div>
              <Button size="sm" variant={isSelected ? "primary" : "secondary"} onClick={() => handleSelectTenant(ten.id)}>
                {isSelected ? t("tenants.selected") : t("tenants.select")}
              </Button>
            </li>
          );
        })}
      </ListPanel>
      {showForm && (
        <FormPanel
          title={t("tenants.createNewTenant")}
          submitLabel={t("tenants.createTenantNow")}
          busy={busy}
          onSubmit={handleCreateTenant}
          onClose={() => setShowForm(false)}
        >
          <p className="text-sm text-ink-muted">{t("tenants.eachTenantReceivesDedicated")}</p>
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
              className="w-full px-3.5 py-2 rounded-lg bg-inset border border-line-strong text-sm"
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
              className="w-full px-3.5 py-2 rounded-lg bg-inset border border-line-strong text-sm font-mono"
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
              className="w-full px-3.5 py-2 rounded-lg bg-inset border border-line-strong text-sm"
            />
          </div>
        </FormPanel>
      )}
    </>
  );
}
