import { useState } from "react";
import { apiRequest } from "../../api";
import { useI18n } from "../../i18n";

type IISBinding = {
  site: string;
  ip?: string;
  port: number;
  host?: string;
  sni: boolean;
};

// Asks the agent for its IIS sites and fills site name, host header and port of the target form.
export function IISSitePicker({
  agentId,
  onPick,
}: {
  agentId: string;
  onPick: (cfg: {
    site_name: string;
    host_header: string;
    port: number;
  }) => void;
}) {
  const { t } = useI18n();
  const [sites, setSites] = useState<IISBinding[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  async function load() {
    setLoading(true);
    setError("");
    try {
      setSites(
        await apiRequest<IISBinding[]>(`/api/v1/agents/${agentId}/iis-sites`, {
          method: "POST",
        }),
      );
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }
  const label = (b: IISBinding) =>
    b.port
      ? t("targets.iisBindingLabel", {
          site: b.site,
          binding: `${b.ip || "*"}:${b.port}${b.host ? ` (${b.host})` : ""}`,
        })
      : t("targets.iisNoHttpsBinding", { site: b.site });
  return (
    <div className="space-y-1.5">
      <button
        type="button"
        onClick={load}
        disabled={loading}
        className="px-3 py-1.5 rounded-lg border border-line-strong text-xs font-semibold cursor-pointer disabled:opacity-40"
      >
        {loading ? t("targets.iisSitesLoading") : t("targets.iisSitesLoad")}
      </button>
      {error && (
        <p
          role="alert"
          className="text-xs text-red-700 dark:text-red-400 break-words"
        >
          {error}
        </p>
      )}
      {sites && sites.length === 0 && (
        <p className="text-xs text-ink-muted">
          {t("targets.iisSitesNone")}
        </p>
      )}
      {sites && sites.length > 0 && (
        <select
          aria-label={t("targets.iisSitesPick")}
          defaultValue=""
          onChange={(e) => {
            const b = sites[Number(e.target.value)];
            if (b)
              onPick({
                site_name: b.site,
                host_header: b.host || "",
                port: b.port || 443,
              });
          }}
          className="w-full min-w-0 px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm"
        >
          <option value="" disabled>
            {t("targets.iisSitesPick")}
          </option>
          {sites.map((b, i) => (
            <option key={i} value={i}>
              {label(b)}
            </option>
          ))}
        </select>
      )}
    </div>
  );
}
