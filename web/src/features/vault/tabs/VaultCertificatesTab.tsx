import { useState } from "react";
import { Download, Upload, Search } from "lucide-react";
import { apiRequest, type CertItem } from "../../../api";
import { useI18n } from "../../../i18n";
import { useVaultCtx } from "../VaultContext";

export function VaultCertificatesTab() {
  const { t } = useI18n();
  const { certs, pushToast, setBusy, setSelectedCert, setPfxExportPass, setShowImport } = useVaultCtx();
  const [search, setSearch] = useState("");
  const filteredCerts = certs.filter((c) => {
    const q = search.toLowerCase().trim();
    if (!q) return true;
    return (
      c.name.toLowerCase().includes(q) ||
      c.common_name.toLowerCase().includes(q) ||
      (c.serial_number || "").toLowerCase().includes(q) ||
      c.profile.toLowerCase().includes(q)
    );
  });
  async function openCertDetails(id: string) {
    setBusy(true);
    try {
      const detail = await apiRequest<CertItem>(`/api/v1/certificates/${id}`);
      setSelectedCert(detail);
      setPfxExportPass("");
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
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
          <button
            onClick={() => setShowImport(true)}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer"
          >
            <Upload className="w-4 h-4" /> {t("vault.importExistingCertificatePfx")}
          </button>
        </div>

        {filteredCerts.length === 0 ? (
          <p className="text-sm text-slate-500 py-6 text-center">{t("vault.matchingCertificatesFoundVault")}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-xs text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
                  <th className="py-2.5">{t("vault.name")}</th>
                  <th className="py-2.5">{t("common.commonName")}</th>
                  <th className="py-2.5">{t("vault.sourceProfile")}</th>
                  <th className="py-2.5">{t("common.validUntil")}</th>
                  <th className="py-2.5">{t("common.status")}</th>
                  <th className="py-2.5">{t("vault.detailsExport")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredCerts.map((c) => (
                  <tr key={c.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-3 font-semibold">{c.name}</td>
                    <td className="py-3 font-mono text-xs text-sky-600 dark:text-sky-400">{c.common_name}</td>
                    <td className="py-3 text-xs">
                      <span className="font-mono">{c.source_type || "internal_ca"}</span> · {c.profile}
                    </td>
                    <td className="py-3 text-xs font-mono">{(c.not_after || "").slice(0, 10)}</td>
                    <td className="py-3">
                      <span
                        className={`px-2.5 py-0.5 text-xs font-semibold rounded-full ${
                          c.status === "revoked"
                            ? "bg-rose-100 text-rose-800 dark:bg-rose-500/20 dark:text-rose-300"
                            : "bg-emerald-100 text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300"
                        }`}
                      >
                        {c.status}
                      </span>
                    </td>
                    <td className="py-3">
                      <button
                        onClick={() => openCertDetails(c.id)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-200 dark:bg-slate-800 hover:bg-sky-600 hover:text-white text-xs font-semibold transition cursor-pointer"
                      >
                        <Download className="w-3.5 h-3.5" /> {t("vault.detailsPfx")}
                      </button>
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
