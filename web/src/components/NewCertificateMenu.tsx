import { Award, ChevronDown, Globe, Plus, Upload } from "lucide-react";
import { useApp } from "../app/AppContext";
import { useI18n } from "../i18n";

/** Ein Einstieg für alle Wege zu einem Zertifikat; die Formulare bleiben in ihren Bereichen. */
export function NewCertificateMenu({ onImport }: { onImport: () => void }) {
  const { t } = useI18n();
  const { navigate } = useApp();
  return (
    <details
      className="relative"
      onKeyDown={(e) => {
        if (e.key !== "Escape") return;
        e.currentTarget.removeAttribute("open");
        e.currentTarget.querySelector("summary")?.focus();
      }}
    >
      <summary className="list-none inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer [&::-webkit-details-marker]:hidden">
        <Plus className="w-4 h-4" aria-hidden="true" />{" "}
        {t("vault.newCertificate")}
        <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
      </summary>
      <div className="absolute right-0 z-20 mt-2 w-72 max-w-[calc(100vw-2rem)] p-1.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-lg">
        {[
          {
            icon: <Award className="w-4 h-4" />,
            label: t("vault.newInternal"),
            hint: t("vault.newInternalHint"),
            go: () => navigate("pki", "overview"),
          },
          {
            icon: <Globe className="w-4 h-4" />,
            label: t("vault.newPublic"),
            hint: t("vault.newPublicHint"),
            go: () => navigate("public_acme", "order"),
          },
          {
            icon: <Upload className="w-4 h-4" />,
            label: t("vault.importExistingCertificatePfx"),
            hint: t("vault.newImportHint"),
            go: onImport,
          },
        ].map((o) => (
          <button
            key={o.label}
            type="button"
            onClick={(e) => {
              e.currentTarget.closest("details")?.removeAttribute("open");
              o.go();
            }}
            className="w-full flex items-start gap-2.5 px-3 py-2 rounded-lg text-left hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            <span
              className="mt-0.5 text-sky-600 dark:text-sky-400"
              aria-hidden="true"
            >
              {o.icon}
            </span>
            <span className="min-w-0">
              <span className="block text-sm font-semibold">{o.label}</span>
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                {o.hint}
              </span>
            </span>
          </button>
        ))}
      </div>
    </details>
  );
}
