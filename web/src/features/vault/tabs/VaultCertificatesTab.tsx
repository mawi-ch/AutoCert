import { useEffect, useState } from "react";
import { Play, RefreshCw, Search, UserRound, X } from "lucide-react";
import { NewCertificateMenu } from "../../../components/NewCertificateMenu";
import { useApp } from "../../../app/AppContext";
import { apiRequest, asArray } from "../../../api";
import { useConfirm } from "../../../components/ConfirmDialog";
import { useI18n } from "../../../i18n";
import { useVaultCtx } from "../VaultContext";
import { useCan } from "../../../lib/permissions";
import { expiry, statusLabel } from "../../../lib/labels";
import { Button } from "../../../components/ui/Button";
import { Lifeline } from "../../../components/Lifeline";

const SOURCES = ["public_acme", "internal_ca", "imported"] as const;
// Target of the dashboard tiles: only what expires in ≤21 days or has expired.
const EXPIRING = "expiring";
const control = "h-9 px-3 rounded-lg bg-inset border border-line-strong text-sm";

export function VaultCertificatesTab() {
  const { t } = useI18n();
  const { certs, setShowImport, busy, setBusy, onChanged, pushToast } =
    useVaultCtx();
  const confirm = useConfirm();
  const { subTab, navigate, targets, loadTenantScopedData, selectedTenantId, token } = useApp();
  const can = useCan();
  const isActive = (c: { status: string }) =>
    c.status !== "revoked" && c.status !== "renewed";
  const [search, setSearch] = useState("");
  const [hideInactive, setHideInactive] = useState(false);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [owner, setOwner] = useState("");
  // #/vault/import (e.g. from the dashboard) opens the import directly.
  useEffect(() => {
    if (subTab !== "import") return;
    setShowImport(true);
    navigate("vault");
  }, [subTab, setShowImport, navigate]);
  // #/vault/<source> filters, #/vault/<certificate id> opens the detail view (VaultAndCrlView).
  const source =
    (SOURCES as readonly string[]).includes(subTab) || subTab === EXPIRING
      ? subTab
      : "";
  const filteredCerts = certs
    .filter((c) => {
      if (hideInactive && !isActive(c)) return false;
      if (source === EXPIRING) {
        if (!isActive(c) || expiry(c.not_after, Date.now(), c.not_before).level === "ok") return false;
      } else if (source && (c.source_type || "internal_ca") !== source)
        return false;
      const q = search.toLowerCase().trim();
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        c.common_name.toLowerCase().includes(q) ||
        (c.serial_number || "").toLowerCase().includes(q) ||
        (c.thumbprint_sha256 || "").toLowerCase().includes(q) ||
        (c.key_algorithm || "").toLowerCase().includes(q) ||
        asArray(c.san_dns).some((s) => s.toLowerCase().includes(q)) ||
        asArray(c.san_ips).some((s) => s.toLowerCase().includes(q)) ||
        c.profile.toLowerCase().includes(q) ||
        (c.owner || "").toLowerCase().includes(q) ||
        (c.notes || "").toLowerCase().includes(q)
      );
    })
    // What expires first is at the top; revoked and replaced ones at the end.
    .sort(
      (a, b) =>
        Number(a.status === "revoked" || a.status === "renewed") -
          Number(b.status === "revoked" || b.status === "renewed") ||
        (a.not_after || "").localeCompare(b.not_after || ""),
    );
  const openCertDetails = (id: string) => navigate("vault", id);
  const renewable =
    source === EXPIRING ? filteredCerts.filter((c) => c.renewable) : [];
  // One after another instead of in parallel: spares the CA/ACME rate limits; the server redeploys assigned target systems.
  async function renewAll() {
    const decision = await confirm({
      title: t("vault.renewAllTitle"),
      message: t("vault.renewAllText", { count: renewable.length }),
      confirmLabel: t("vault.renewAllConfirm"),
      danger: false,
    });
    if (!decision.ok) return;
    setBusy(true);
    let ok = 0;
    let failed = 0;
    for (const c of renewable) {
      try {
        await apiRequest(`/api/v1/certificates/${c.id}/renew`, {
          method: "POST",
          body: { revoke_after_days: null },
        });
        ok++;
      } catch {
        failed++;
      }
    }
    setBusy(false);
    pushToast(failed ? "err" : "ok", t("vault.renewAllDone", { ok, failed }));
    onChanged();
  }
  // Several certificates at once: roll out again to their systems, or name who is responsible.
  const canPick = can("deploy_target") || can("issue_cert");
  const selected = filteredCerts.filter((c) => picked.has(c.id));
  const selectedTargets = targets.filter((tg) => selected.some((c) => c.id === tg.assigned_cert_id));
  const allPicked = filteredCerts.length > 0 && selected.length === filteredCerts.length;
  function toggle(id: string) {
    const next = new Set(picked);
    if (!next.delete(id)) next.add(id);
    setPicked(next);
  }
  // One request after another, like renewAll; the result names how many worked.
  async function bulk(items: { run: () => Promise<unknown> }[], done: (ok: number, failed: number) => string) {
    setBusy(true);
    let ok = 0;
    let failed = 0;
    for (const it of items) {
      try {
        await it.run();
        ok++;
      } catch {
        failed++;
      }
    }
    setBusy(false);
    pushToast(failed ? "err" : "ok", done(ok, failed));
    setPicked(new Set());
    // Owner and rollout do not change firewall rules: reload without the firewall notice of onChanged.
    void loadTenantScopedData(selectedTenantId, token);
  }
  async function redeploySelected() {
    const decision = await confirm({
      title: t("vault.bulkDeployTitle"),
      message: t("vault.bulkDeployText", { count: selectedTargets.length }),
      confirmLabel: t("vault.bulkDeploy"),
      danger: false,
    });
    if (!decision.ok) return;
    await bulk(
      selectedTargets.map((tg) => ({ run: () => apiRequest(`/api/v1/targets/${tg.id}/deploy`, { method: "POST" }) })),
      (ok, failed) => t("vault.bulkDeployDone", { ok, failed }),
    );
  }
  async function setOwnerSelected() {
    await bulk(
      selected.map((c) => ({
        run: () => apiRequest(`/api/v1/certificates/${c.id}`, { method: "PATCH", body: { owner: owner.trim(), notes: c.notes ?? "" } }),
      })),
      (ok, failed) => t("vault.bulkOwnerDone", { ok, failed }),
    );
    setOwner("");
  }
  return (
    <div className="rounded-xl bg-surface border border-line">
      <div className="flex flex-wrap items-center gap-3 px-5 py-3 border-b border-line">
        <div className="relative flex-1 min-w-[240px] max-w-md">
          <Search className="w-4 h-4 text-ink-faint absolute left-3 top-2.5" aria-hidden="true" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t("vault.searchFqdnNameSerial")}
            aria-label={t("vault.searchFqdnNameSerial")}
            className={`${control} w-full pl-9`}
          />
        </div>
        <select
          aria-label={t("vault.sourceFilter")}
          value={source}
          onChange={(e) => navigate("vault", e.target.value || undefined)}
          className={`${control} min-w-0`}
        >
          <option value="">{t("vault.sourceAll")}</option>
          <option value="public_acme">{t("vault.sourcePublic")}</option>
          <option value="internal_ca">{t("vault.sourceInternal")}</option>
          <option value="imported">{t("vault.sourceImported")}</option>
          <option value={EXPIRING}>{t("vault.filterExpiring")}</option>
        </select>
        <label className="inline-flex items-center gap-1.5 text-xs text-ink-muted cursor-pointer select-none">
          <input
            type="checkbox"
            checked={hideInactive}
            onChange={(e) => setHideInactive(e.target.checked)}
            className="rounded"
          />
          <span>{t("vault.hideInactive")}</span>
        </label>
        <span className="flex-1" />
        {renewable.length > 0 && can("issue_cert") && (
          <Button disabled={busy} onClick={renewAll}>
            <RefreshCw className="w-4 h-4" aria-hidden="true" /> {t("vault.renewAll", { count: renewable.length })}
          </Button>
        )}
        <NewCertificateMenu onImport={() => setShowImport(true)} />
      </div>

      {selected.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 px-5 py-2.5 border-b border-line bg-accent-soft" role="region" aria-label={t("vault.bulkSelected", { count: selected.length })}>
          <span className="text-sm font-semibold tabular-nums mr-2">{t("vault.bulkSelected", { count: selected.length })}</span>
          {can("deploy_target") && (
            <Button size="sm" disabled={busy || selectedTargets.length === 0} onClick={redeploySelected}>
              <Play className="w-3.5 h-3.5" aria-hidden="true" /> {t("vault.bulkDeployCount", { count: selectedTargets.length })}
            </Button>
          )}
          {can("issue_cert") && (
            <span className="inline-flex items-center gap-1.5 min-w-0">
              <input
                value={owner}
                onChange={(e) => setOwner(e.target.value)}
                maxLength={200}
                placeholder={t("vault.owner")}
                aria-label={t("vault.owner")}
                className="h-8 w-48 min-w-0 px-2.5 rounded-lg bg-inset border border-line-strong text-sm"
              />
              <Button size="sm" disabled={busy} onClick={setOwnerSelected}>
                <UserRound className="w-3.5 h-3.5" aria-hidden="true" /> {t(owner.trim() ? "vault.bulkOwnerSet" : "vault.bulkOwnerClear")}
              </Button>
            </span>
          )}
          <span className="flex-1" />
          <Button size="sm" variant="ghost" onClick={() => setPicked(new Set())}>
            <X className="w-3.5 h-3.5" aria-hidden="true" /> {t("vault.bulkClear")}
          </Button>
        </div>
      )}

      {filteredCerts.length === 0 ? (
        <p className="text-sm text-ink-muted py-10 text-center">{t("vault.matchingCertificatesFoundVault")}</p>
      ) : (
        <table className="block lg:table w-full text-sm">
          <thead className="hidden lg:table-header-group">
            <tr className="text-left text-xs text-ink-muted border-b border-line">
              {canPick && (
                <th className="py-2 pl-5 w-8">
                  <input
                    type="checkbox"
                    checked={allPicked}
                    onChange={() => setPicked(allPicked ? new Set() : new Set(filteredCerts.map((c) => c.id)))}
                    aria-label={t("vault.bulkSelectAll")}
                    className="rounded"
                  />
                </th>
              )}
              <th className={`font-medium py-2 ${canPick ? "pl-3" : "pl-5"} pr-3`}>{t("vault.name")}</th>
              <th className="font-medium py-2 px-3">{t("common.commonName")}</th>
              <th className="font-medium py-2 px-3">{t("vault.sourceProfile")}</th>
              <th className="font-medium py-2 px-3 w-72">{t("vault.lifetime")}</th>
              <th className="font-medium py-2 px-3">{t("common.status")}</th>
              <th className="py-2 pl-3 pr-5">
                <span className="sr-only">{t("vault.actions")}</span>
              </th>
            </tr>
          </thead>
          <tbody className="block lg:table-row-group divide-y divide-line">
            {filteredCerts.map((c) => {
              const due =
                c.renewable &&
                isActive(c) &&
                expiry(c.not_after, Date.now(), c.not_before).level !== "ok" &&
                can("issue_cert");
              return (
                <tr key={c.id} className="block lg:table-row px-5 py-3 lg:p-0 space-y-1 lg:space-y-0 hover:bg-raised">
                  {canPick && (
                    <td className="inline-block lg:table-cell align-top lg:align-middle lg:py-2.5 lg:pl-5 mr-2 lg:mr-0">
                      <input
                        type="checkbox"
                        checked={picked.has(c.id)}
                        onChange={() => toggle(c.id)}
                        aria-label={t("vault.bulkSelectOne", { name: c.name })}
                        className="rounded"
                      />
                    </td>
                  )}
                  <td className={`inline-block lg:table-cell lg:py-2.5 ${canPick ? "lg:pl-3" : "lg:pl-5"} lg:pr-3 lg:max-w-[18rem]`}>
                    <button
                      type="button"
                      onClick={() => openCertDetails(c.id)}
                      className="font-semibold text-left break-words hover:text-accent-ink hover:underline cursor-pointer"
                    >
                      {c.name}
                    </button>
                    {(c.owner || c.notes) && (
                      <span className="block text-xs text-ink-faint truncate" title={c.notes}>
                        {[c.owner, c.notes].filter(Boolean).join(" · ")}
                      </span>
                    )}
                  </td>
                  <td className="block lg:table-cell lg:py-2.5 lg:px-3 font-mono text-xs [overflow-wrap:anywhere]">
                    <div>{c.common_name}</div>
                    {(c.key_algorithm || asArray(c.san_dns).length + asArray(c.san_ips).length > 1) && (
                      <div className="text-ink-faint font-sans mt-0.5 flex flex-wrap gap-1.5">
                        {c.key_algorithm && <span className="font-mono">{c.key_algorithm}</span>}
                        {asArray(c.san_dns).length + asArray(c.san_ips).length > 1 && (
                          <span>· {t("vault.sanCount", { count: asArray(c.san_dns).length + asArray(c.san_ips).length })}</span>
                        )}
                      </div>
                    )}
                  </td>
                  <td className="block lg:table-cell lg:py-2.5 lg:px-3 text-xs text-ink-muted">
                    {statusLabel(t, c.source_type || "internal_ca")} · {c.profile}
                  </td>
                  <td className="block lg:table-cell lg:py-2.5 lg:px-3 max-w-sm">
                    <Lifeline cert={c} targets={targets.filter((tg) => tg.assigned_cert_id === c.id)} />
                  </td>
                  <td className="inline-block lg:table-cell lg:py-2.5 lg:px-3 mr-2 lg:mr-0">
                    <span
                      className={`px-2 py-0.5 text-xs font-semibold rounded-full whitespace-nowrap ${
                        c.status === "revoked" || c.status === "expired" || c.status === "error"
                          ? "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                          : c.status === "renewed" || c.status === "pending"
                            ? "bg-raised text-ink-muted"
                            : "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                      }`}
                    >
                      {statusLabel(t, c.status)}
                    </span>
                  </td>
                  <td className="inline-block lg:table-cell lg:py-2.5 lg:pl-3 lg:pr-5 lg:text-right">
                    {/* Renewal runs via the detail view (delay until the old certificate is revoked). */}
                    {due && (
                      <Button size="sm" onClick={() => openCertDetails(c.id)}>
                        <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" /> {t("vault.renew")}
                      </Button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </div>
  );
}
