import { useEffect, useState } from "react";
import { Download, RefreshCw, Search } from "lucide-react";
import { NewCertificateMenu } from "../../../components/NewCertificateMenu";
import { useApp } from "../../../app/AppContext";
import { apiRequest, asArray } from "../../../api";
import { useConfirm } from "../../../components/ConfirmDialog";
import { useI18n } from "../../../i18n";
import { useVaultCtx } from "../VaultContext";
import { useCan } from "../../../lib/permissions";
import {
  expiry,
  expiryClass,
  expiryText,
  statusLabel,
} from "../../../lib/labels";

const SOURCES = ["public_acme", "internal_ca", "imported"] as const;
// Target of the dashboard tiles: only what expires in ≤21 days or has expired.
const EXPIRING = "expiring";

export function VaultCertificatesTab() {
  const { t } = useI18n();
  const { certs, setShowImport, busy, setBusy, onChanged, pushToast } =
    useVaultCtx();
  const confirm = useConfirm();
  const { subTab, navigate } = useApp();
  const can = useCan();
  const isActive = (c: { status: string }) =>
    c.status !== "revoked" && c.status !== "renewed";
  const [search, setSearch] = useState("");
  const [hideInactive, setHideInactive] = useState(false);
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
  return (
    <>
      <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="relative flex-1 min-w-[240px] max-w-md">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-2.5" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t("vault.searchFqdnNameSerial")}
              className="w-full pl-9 pr-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
            />
          </div>
          <select
            aria-label={t("vault.sourceFilter")}
            value={source}
            onChange={(e) => navigate("vault", e.target.value || undefined)}
            className="min-w-0 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
          >
            <option value="">{t("vault.sourceAll")}</option>
            <option value="public_acme">{t("vault.sourcePublic")}</option>
            <option value="internal_ca">{t("vault.sourceInternal")}</option>
            <option value="imported">{t("vault.sourceImported")}</option>
            <option value={EXPIRING}>{t("vault.filterExpiring")}</option>
          </select>
          <label className="inline-flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={hideInactive}
              onChange={(e) => setHideInactive(e.target.checked)}
              className="rounded"
            />
            <span>{t("vault.hideInactive")}</span>
          </label>
          {renewable.length > 0 && can("issue_cert") && (
            <button
              type="button"
              disabled={busy}
              onClick={renewAll}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-amber-600 hover:bg-amber-500 disabled:opacity-50 text-white text-sm font-semibold cursor-pointer"
            >
              <RefreshCw className="w-4 h-4" />{" "}
              {t("vault.renewAll", { count: renewable.length })}
            </button>
          )}
          <NewCertificateMenu onImport={() => setShowImport(true)} />
        </div>

        {filteredCerts.length === 0 ? (
          <p className="text-sm text-slate-500 py-6 text-center">
            {t("vault.matchingCertificatesFoundVault")}
          </p>
        ) : (
          <div className="sm:overflow-x-auto">
            <table className="block sm:table w-full text-sm">
              <thead className="hidden sm:table-header-group">
                <tr className="text-left text-xs text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
                  <th className="py-2.5">{t("vault.name")}</th>
                  <th className="py-2.5">{t("common.commonName")}</th>
                  <th className="py-2.5">{t("vault.sourceProfile")}</th>
                  <th className="py-2.5">{t("common.validUntil")}</th>
                  <th className="py-2.5">{t("common.status")}</th>
                  <th className="py-2.5">{t("vault.detailsExport")}</th>
                </tr>
              </thead>
              <tbody className="block sm:table-row-group divide-y divide-slate-200 dark:divide-slate-800">
                {filteredCerts.map((c) => (
                  <tr
                    key={c.id}
                    className="block sm:table-row py-3 sm:py-0 space-y-1 sm:space-y-0 hover:bg-slate-50 dark:hover:bg-slate-800/40"
                  >
                    <td className="block sm:table-cell sm:py-3 font-semibold sm:max-w-[16rem] break-words">
                      {c.name}
                      {(c.owner || c.notes) && (
                        <span
                          className="block text-[11px] font-normal text-slate-500 truncate"
                          title={c.notes}
                        >
                          {[c.owner, c.notes].filter(Boolean).join(" · ")}
                        </span>
                      )}
                    </td>
                    <td className="block sm:table-cell sm:py-3 font-mono text-xs text-sky-600 dark:text-sky-400 [overflow-wrap:anywhere]">
                      <div>{c.common_name}</div>
                      {(c.key_algorithm || asArray(c.san_dns).length + asArray(c.san_ips).length > 1) && (
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 font-sans mt-0.5 flex flex-wrap gap-1.5">
                          {c.key_algorithm && <span className="font-mono">{c.key_algorithm}</span>}
                          {asArray(c.san_dns).length + asArray(c.san_ips).length > 1 && (
                            <span>· {t("vault.sanCount", { count: asArray(c.san_dns).length + asArray(c.san_ips).length })}</span>
                          )}
                        </div>
                      )}
                    </td>
                    <td className="block sm:table-cell sm:py-3 text-xs">
                      {statusLabel(t, c.source_type || "internal_ca")} ·{" "}
                      {c.profile}
                    </td>
                    <td className="block sm:table-cell sm:py-3 text-xs">
                      <span className="font-mono">
                        {(c.not_after || "").slice(0, 10)}
                      </span>
                      {isActive(c) && (
                        <span
                          className={`ml-2 sm:ml-0 sm:block ${expiryClass[expiry(c.not_after, Date.now(), c.not_before).level]}`}
                        >
                          {expiryText(t, expiry(c.not_after, Date.now(), c.not_before).days)}
                        </span>
                      )}
                    </td>
                    <td className="inline-block sm:table-cell sm:py-3 mr-2 sm:mr-0">
                      <span
                        className={`px-2.5 py-0.5 text-xs font-semibold rounded-full ${
                          c.status === "revoked" ||
                          c.status === "expired" ||
                          c.status === "error"
                            ? "bg-rose-100 text-rose-800 dark:bg-rose-500/20 dark:text-rose-300"
                            : c.status === "renewed" || c.status === "pending"
                              ? "bg-slate-200 text-slate-700 dark:bg-slate-700/50 dark:text-slate-300"
                              : "bg-emerald-100 text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300"
                        }`}
                      >
                        {statusLabel(t, c.status)}
                      </span>
                    </td>
                    <td className="inline-block sm:table-cell sm:py-3">
                      <button
                        onClick={() => openCertDetails(c.id)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-200 dark:bg-slate-800 hover:bg-sky-600 hover:text-white text-xs font-semibold transition cursor-pointer"
                      >
                        <Download className="w-3.5 h-3.5" />{" "}
                        {t("vault.detailsPfx")}
                      </button>
                      {/* Renewal runs via the detail view (delay until the old certificate is revoked). */}
                      {c.renewable &&
                        isActive(c) &&
                        expiry(c.not_after, Date.now(), c.not_before).level !== "ok" &&
                        can("issue_cert") && (
                          <button
                            onClick={() => openCertDetails(c.id)}
                            className="ml-2 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-semibold transition cursor-pointer"
                          >
                            <RefreshCw
                              className="w-3.5 h-3.5"
                              aria-hidden="true"
                            />{" "}
                            {t("vault.renew")}
                          </button>
                        )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
