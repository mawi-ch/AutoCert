import React, { useCallback, useEffect, useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { FormPanel } from "../../components/ui/ListPanel";
import { apiRequest, asArray } from "../../api";
import { useApp } from "../../app/AppContext";
import { CopyButton } from "../../components/CopyButton";
import { useConfirm } from "../../components/ConfirmDialog";
import { useI18n } from "../../i18n";
import { acmeBaseUrl } from "../../lib/acmeUrl";
import { useCan } from "../../lib/permissions";
import { usePkiCtx } from "../pki/PkiContext";

type EstProfile = {
  id: string;
  label: string;
  description?: string;
  issuing_ca_id: string;
  validity_days: number;
  cert_profile: string;
  allowed_domains: string[];
};

const field =
  "w-full min-w-0 px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm";

/** EST (RFC 7030) enrollment profiles for devices such as switches, access points and printers. */
export function EstProfilesCard() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const { busy, setBusy, pushToast, sys, selectedTenantId } = useApp();
  const { subCAs } = usePkiCtx();
  const [profiles, setProfiles] = useState<EstProfile[]>([]);
  const [showForm, setShowForm] = useState(false);
  const [label, setLabel] = useState("");
  const [caId, setCaId] = useState("");
  const [validity, setValidity] = useState(365);
  const [certProfile, setCertProfile] = useState("tls_server");
  const [domains, setDomains] = useState("");
  const [description, setDescription] = useState("");
  const [created, setCreated] = useState<{
    url: string;
    username: string;
    password: string;
  } | null>(null);
  const load = useCallback(() => {
    if (!selectedTenantId) return;
    apiRequest<EstProfile[]>("/api/v1/est-profiles")
      .then((list) => setProfiles(asArray(list)))
      .catch(() => setProfiles([]));
  }, [selectedTenantId]);
  useEffect(load, [load]);
  const estBase = `${acmeBaseUrl(sys).replace(/\/acme$/, "")}/.well-known/est/`;
  const usageLabel = (profile: string) =>
    profile === "tls_client"
      ? t("pki.estUsageClient")
      : profile === "tls_server_client"
        ? t("pki.estUsageBoth")
        : t("pki.estUsageServer");
  const caName = (id: string) =>
    subCAs.find((c) => c.id === id)?.common_name ?? id;

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const out = await apiRequest<{
        profile: EstProfile;
        username: string;
        password: string;
      }>("/api/v1/est-profiles", {
        method: "POST",
        body: {
          label,
          description,
          issuing_ca_id: caId || subCAs[0]?.id || "",
          validity_days: validity,
          cert_profile: certProfile,
          allowed_domains: domains
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
        },
      });
      setShowForm(false);
      setCreated({
        url: estBase + out.profile.label,
        username: out.username,
        password: out.password,
      });
      setLabel("");
      setDescription("");
      setDomains("");
      load();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleDelete(p: EstProfile) {
    const decision = await confirm({
      title: t("pki.estDelete"),
      message: t("pki.estDeleteConfirm", { label: p.label }),
      confirmLabel: t("common.delete"),
    });
    if (!decision.ok) return;
    try {
      await apiRequest(`/api/v1/est-profiles/${p.id}`, { method: "DELETE" });
      load();
    } catch (err) {
      pushToast("err", (err as Error).message);
    }
  }

  return (
    <section className="rounded-xl border border-line bg-surface min-w-0" aria-labelledby="est-title">
      <div className="flex flex-wrap items-center justify-between gap-2 px-5 py-3 min-h-14 border-b border-line">
        <h3 id="est-title" className="text-sm font-semibold">
          {t("pki.estTitle")} <span className="ml-1 text-ink-faint font-normal tabular-nums">{profiles.length}</span>
        </h3>
        {can("manage_pki") && subCAs.length > 0 && (
          <Button variant="primary" size="sm" onClick={() => setShowForm(true)}>
            <Plus className="w-3.5 h-3.5" aria-hidden="true" /> {t("pki.estNew")}
          </Button>
        )}
      </div>
      <div className="px-5 py-3 space-y-3">
      <p className="text-xs text-ink-muted">
        {t("pki.estHint")}
      </p>
      {profiles.length > 0 && (
        <ul className="divide-y divide-line">
          {profiles.map((p) => (
            <li
              key={p.id}
              className="py-2 flex items-start justify-between gap-3"
            >
              <div className="min-w-0 text-xs space-y-0.5">
                <div className="font-semibold text-sm break-words">
                  {p.label}
                  {p.description ? ` – ${p.description}` : ""}
                </div>
                <div className="font-mono break-all">{estBase + p.label}</div>
                <div className="text-ink-muted break-words">
                  {t("pki.estProfileInfo", {
                    ca: caName(p.issuing_ca_id),
                    days: p.validity_days,
                    usage: usageLabel(p.cert_profile),
                    domains: p.allowed_domains.join(", "),
                  })}
                </div>
              </div>
              {can("manage_pki") && (
                <button
                  type="button"
                  onClick={() => void handleDelete(p)}
                  aria-label={t("pki.estDeleteConfirm", { label: p.label })}
                  className="shrink-0 p-1.5 rounded-lg text-red-600 hover:bg-red-500/10 cursor-pointer"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {created && (
        <div
          role="status"
          className="p-3 rounded-lg border border-emerald-500/40 bg-emerald-500/10 text-xs space-y-1"
        >
          <div className="font-semibold">{t("pki.estCreatedOnce")}</div>
          {(
            [
              [t("pki.estUrl"), created.url],
              [t("pki.estUsername"), created.username],
              [t("pki.estPassword"), created.password],
            ] as const
          ).map(([k, v]) => (
            <div key={k} className="flex items-center gap-2 min-w-0">
              <span className="shrink-0 w-20">{k}</span>
              <code className="min-w-0 break-all">{v}</code>
              <CopyButton text={v} className="shrink-0" />
            </div>
          ))}
        </div>
      )}
      {showForm && (
        <FormPanel title={t("pki.estNew")} submitLabel={t("pki.estCreate")} busy={busy} onSubmit={handleCreate} onClose={() => setShowForm(false)}>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <input
            aria-label={t("pki.estLabel")}
            placeholder={t("pki.estLabel")}
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            required
            pattern="[a-z0-9][a-z0-9\-]{0,62}"
            className={`${field} font-mono`}
          />
          <input
            aria-label={t("pki.estDescription")}
            placeholder={t("pki.estDescription")}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            className={field}
          />
          <select
            aria-label={t("pki.estIssuingCa")}
            value={caId || subCAs[0]?.id || ""}
            onChange={(e) => setCaId(e.target.value)}
            className={field}
          >
            {subCAs.map((c) => (
              <option key={c.id} value={c.id}>
                {c.common_name} ({c.slug})
              </option>
            ))}
          </select>
          <label className="flex items-center gap-2 text-xs min-w-0">
            <span className="shrink-0">{t("pki.estValidityDays")}</span>
            <input
              type="number"
              min={1}
              max={397}
              value={validity}
              onChange={(e) => setValidity(Number(e.target.value))}
              className={field}
            />
          </label>
        </div>
        <select
          aria-label={t("pki.estCertProfile")}
          value={certProfile}
          onChange={(e) => setCertProfile(e.target.value)}
          className={field}
        >
          <option value="tls_server">{t("pki.estUsageServer")}</option>
          <option value="tls_client">{t("pki.estUsageClient")}</option>
          <option value="tls_server_client">{t("pki.estUsageBoth")}</option>
        </select>
        <input
          aria-label={t("pki.allowedFqdnsWildcardsE")}
          placeholder={t("pki.allowedFqdnsWildcardsE")}
          value={domains}
          onChange={(e) => setDomains(e.target.value)}
          required
          className={`${field} font-mono`}
        />
        <p className="text-xs text-ink-muted">
          {t("common.domainPatternHelp")}
        </p>
        </FormPanel>
      )}
      </div>
    </section>
  );
}
