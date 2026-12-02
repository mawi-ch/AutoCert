import React, { useEffect, useState } from "react";
import {
  Globe,
  CheckCircle2,
  AlertTriangle,
  Copy,
  Trash2,
  Search,
  KeyRound,
  Sparkles,
  ArrowRight,
  ShieldCheck,
} from "lucide-react";
import { SubTabBar } from "./SubTabBar";
import {
  apiRequest,
  asArray,
  type ProviderTemplate,
  type DNSProviderItem,
  type ACMEAccountItem,
  type CNAMEDiagnostic,
} from "./api";
import { Lang, tr } from "./i18n";
import { useConfirm } from "./ConfirmDialog";
import { useCan } from "./permissions";

interface Props {
  tenantId: string;
  lang?: Lang;
  onChanged: () => void;
  pushToast: (kind: "ok" | "err", text: string) => void;
}

export default function PublicACMEView({ tenantId, lang = "de", onChanged, pushToast }: Props) {
  const confirm = useConfirm();
  const can = useCan();
  const [subTab, setSubTab] = useState<"dns" | "accounts" | "order">("dns");
  const [busy, setBusy] = useState(false);

  const [templates, setTemplates] = useState<ProviderTemplate[]>([]);
  const [providers, setProviders] = useState<DNSProviderItem[]>([]);
  const [accounts, setAccounts] = useState<ACMEAccountItem[]>([]);

  // Selected template & dynamic credential form
  const [selectedCode, setSelectedCode] = useState<string>("infomaniak");
  const [provName, setProvName] = useState<string>("");
  const [aliasDomain, setAliasDomain] = useState<string>("");
  const [fieldValues, setFieldValues] = useState<Record<string, string>>({});

  // Live CNAME Calculator & Checker
  const [testDomain, setTestDomain] = useState<string>("kunde.ch");
  const [testAlias, setTestAlias] = useState<string>("acme-auth.example.com");
  const [cnameDiag, setCnameDiag] = useState<CNAMEDiagnostic | null>(null);

  // Public ACME Account Form
  const [accName, setAccName] = useState("Let's Encrypt Staging");
  const [accPreset, setAccPreset] = useState("letsencrypt_staging");
  const [accCustomURL, setAccCustomURL] = useState("");
  const [accEmail, setAccEmail] = useState("");
  const [accEabKID, setAccEabKID] = useState("");
  const [accEabHMAC, setAccEabHMAC] = useState("");

  // Public Cert Order Form
  const [ordName, setOrdName] = useState("");
  const [ordCN, setOrdCN] = useState("");
  const [ordSANs, setOrdSANs] = useState("");
  const [ordKeyAlg, setOrdKeyAlg] = useState("ECDSA-P256");
  const [ordAccId, setOrdAccId] = useState("");
  const [ordDnsId, setOrdDnsId] = useState("");

  async function loadAll() {
    if (!tenantId) return;
    try {
      const [tmpls, provs, accs] = await Promise.all([
        apiRequest<ProviderTemplate[]>("/api/v1/dns-providers/templates"),
        apiRequest<DNSProviderItem[]>("/api/v1/dns-providers"),
        apiRequest<ACMEAccountItem[]>("/api/v1/acme/accounts"),
      ]);
      const safeT = asArray(tmpls);
      const safeP = asArray(provs);
      const safeA = asArray(accs);
      setTemplates(safeT);
      setProviders(safeP);
      setAccounts(safeA);
      if (safeP.length > 0 && !ordDnsId) setOrdDnsId(safeP[0].id);
      if (safeA.length > 0 && !ordAccId) setOrdAccId(safeA[0].id);
    } catch (err) {
      pushToast("err", (err as Error).message);
    }
  }

  useEffect(() => {
    loadAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tenantId]);

  const activeTemplate = templates.find((t) => t.code === selectedCode) || templates[0];
  const chTemplates = templates.filter((t) => t.region === "CH");
  const otherTemplates = templates.filter((t) => t.region !== "CH");

  const cleanCustDom = testDomain.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
  const cleanAliasDom = testAlias.trim().toLowerCase().replace(/\.$/, "");
  const computedTarget = cleanAliasDom
    ? `_acme-challenge.${cleanCustDom}.${cleanAliasDom}`
    : `_acme-challenge.${cleanCustDom}`;

  async function handleSaveProvider(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await apiRequest("/api/v1/dns-providers", {
        method: "POST",
        body: {
          name: provName,
          provider_code: selectedCode,
          challenge_alias_domain: aliasDomain,
          propagation_timeout_seconds: 90,
          credentials: fieldValues,
        },
      });
      setProvName("");
      setFieldValues({});
      pushToast("ok", `DNS-01 Provider "${provName}" gespeichert.`);
      await loadAll();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteProvider(id: string) {
    const name = providers.find((x) => x.id === id)?.name ?? id;
    const decision = await confirm({
      title: tr(lang, "DNS-Provider löschen?", "Delete DNS provider?"),
      message: tr(
        lang,
        `„${name}“ wird entfernt. Öffentliche Zertifikate, die diesen Provider für DNS-01 nutzen, können nicht mehr erneuert werden.`,
        `"${name}" will be removed. Public certificates using this provider for DNS-01 can no longer be renewed.`
      ),
      confirmLabel: tr(lang, "Löschen", "Delete"),
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/dns-providers/${id}`, { method: "DELETE" });
      pushToast("ok", "DNS-Provider gelöscht.");
      await loadAll();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleCheckCNAME() {
    setBusy(true);
    try {
      const out = await apiRequest<CNAMEDiagnostic>("/api/v1/dns-providers/check-cname", {
        method: "POST",
        body: { domain: testDomain, challenge_alias_domain: testAlias },
      });
      setCnameDiag(out);
      pushToast(out.delegation_ready ? "ok" : "err", out.message);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateAccount(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await apiRequest("/api/v1/acme/accounts", {
        method: "POST",
        body: {
          name: accName,
          preset: accPreset,
          directory_url: accCustomURL,
          email: accEmail,
          eab_kid: accEabKID,
          eab_hmac_key: accEabHMAC,
        },
      });
      setAccEmail("");
      setAccEabKID("");
      setAccEabHMAC("");
      pushToast("ok", "Öffentlicher ACME-Account inkl. ECDSA P-256 Schlüssel angelegt.");
      await loadAll();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteAccount(id: string) {
    const name = accounts.find((x) => x.id === id)?.name ?? id;
    const decision = await confirm({
      title: tr(lang, "ACME-Account löschen?", "Delete ACME account?"),
      message: tr(
        lang,
        `„${name}“ wird entfernt. Der Account-Schlüssel ist danach unwiederbringlich verloren; bestehende Zertifikate können damit nicht mehr widerrufen oder erneuert werden.`,
        `"${name}" will be removed. The account key is lost permanently; existing certificates can no longer be revoked or renewed with it.`
      ),
      confirmLabel: tr(lang, "Löschen", "Delete"),
      requireText: name,
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/acme/accounts/${id}`, { method: "DELETE" });
      pushToast("ok", "ACME-Account entfernt.");
      await loadAll();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleOrderPublicCert(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const sans = ordSANs
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      await apiRequest("/api/v1/certificates/public", {
        method: "POST",
        body: {
          name: ordName,
          common_name: ordCN,
          san_dns: sans,
          key_algorithm: ordKeyAlg,
          acme_account_id: ordAccId,
          dns_provider_id: ordDnsId,
        },
      });
      setOrdName("");
      setOrdCN("");
      setOrdSANs("");
      pushToast("ok", "Öffentliches Zertifikat erfolgreich per DNS-01 ausgestellt!");
      onChanged();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      {/* Header & Sub-Navigation */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold tracking-tight flex items-center gap-2.5">
            <Globe className="w-6 h-6 text-sky-400" /> {tr(lang, "Öffentliche Zertifikate & DNS-01 (Let's Encrypt / EAB)", "Public Certificates & DNS-01 (Let's Encrypt / EAB)")}
          </h2>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            {tr(
              lang,
              "100 % Outbound-Only (keine eingehenden Firewall-Ports nötig) · Wildcard- & SAN-Zertifikate per Direkt-API oder CNAME-Delegation.",
              "100% Outbound-Only (no inbound firewall ports required) · Wildcard & SAN certificates via Direct API or CNAME delegation."
            )}
          </p>
        </div>

        <SubTabBar
          activeId={subTab}
          onChange={setSubTab}
          tabs={[
            {
              id: "dns",
              label: `1. ${tr(lang, "DNS-01 Provider & Vorlagen", "DNS-01 Providers & Templates")}`,
              count: providers.length,
              icon: <Globe className="w-3.5 h-3.5" />,
            },
            {
              id: "accounts",
              label: `2. ${tr(lang, "Öffentliche CAs / Accounts", "Public CAs / Accounts")}`,
              count: accounts.length,
              icon: <KeyRound className="w-3.5 h-3.5" />,
            },
            {
              id: "order",
              label: `3. ${tr(lang, "Wildcard / FQDN bestellen", "Order Wildcard / FQDN")}`,
              icon: <ShieldCheck className="w-3.5 h-3.5" />,
            },
          ]}
        />
      </div>

      {/* ==================== SUB-TAB 1: DNS-01 TEMPLATES & CNAME ==================== */}
      {subTab === "dns" && (
        <div className="space-y-6">
          {/* 1. Ganz oben sofort sichtbar: Eingerichtete DNS-01 Provider */}
          <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
              <h3 className="text-base font-bold">
                {tr(lang, "Eingerichtete DNS-01 Provider", "Configured DNS-01 Providers")} ({providers.length})
              </h3>
              <a
                href="#dns-provider-setup"
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold"
              >
                + {tr(lang, "Neuen DNS-Provider einrichten", "Add New DNS Provider")}
              </a>
            </div>
            {providers.length === 0 ? (
              <p className="text-sm text-slate-500 dark:text-slate-400">
                {tr(lang, "Noch kein DNS-01 Provider in diesem Mandanten hinterlegt. Wähle unten einen Provider aus.", "No DNS-01 provider configured in this tenant yet. Select a provider below.")}
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-left text-xs text-slate-400 border-b border-slate-200 dark:border-slate-800">
                      <th className="py-2">{tr(lang, "Name", "Name")}</th>
                      <th className="py-2">{tr(lang, "Treiber", "Driver")}</th>
                      <th className="py-2">{tr(lang, "CNAME-Alias-Zone", "CNAME Alias Zone")}</th>
                      <th className="py-2">{tr(lang, "Public-ACME-Proxy (Synology/Exchange)", "Public ACME Proxy (Synology/Exchange)")}</th>
                      <th className="py-2">{tr(lang, "DB-Schutz", "DB Protection")}</th>
                      <th className="py-2">{tr(lang, "Aktion", "Action")}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {providers.map((p) => {
                      const proxyUrl = `https://${window.location.hostname}:8444/acme/public/${p.id}/directory`;
                      return (
                      <tr key={p.id}>
                        <td className="py-3 font-semibold">{p.name}</td>
                        <td className="py-3 font-mono text-xs text-sky-500 dark:text-sky-400">{p.provider_code}</td>
                        <td className="py-3 font-mono text-xs">
                          {p.challenge_alias_domain || <span className="text-slate-500">{tr(lang, "Direktmodus", "Direct Mode")}</span>}
                        </td>
                        <td className="py-3">
                          <button
                            type="button"
                            onClick={() => {
                              navigator.clipboard.writeText(proxyUrl);
                              pushToast("ok", tr(lang, "Public-ACME-Proxy URL kopiert.", "Public ACME Proxy URL copied."));
                            }}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-sky-600 hover:text-white text-[11px] font-mono cursor-pointer"
                          >
                            <Copy className="w-3 h-3" /> :8444/acme/public/…
                          </button>
                        </td>
                        <td className="py-3 text-xs">{p.storage_mode}</td>
                        <td className="py-3">
                          {can("manage_pki") && (
                          <button
                            onClick={() => handleDeleteProvider(p.id)}
                            className="p-1.5 rounded-lg hover:bg-rose-500/20 text-rose-400 cursor-pointer"
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
)}
                        </td>
                      </tr>
                    );})}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div id="dns-provider-setup" className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Left: Provider Catalog */}
            <div className="lg:col-span-5 p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
              <div>
                <div className="text-xs font-bold uppercase tracking-wider text-sky-600 dark:text-sky-400 mb-2">
                  {tr(lang, "Europäische & DACH DNS-Provider", "European & Regional DNS Providers")}
                </div>
                <div className="space-y-1.5">
                  {chTemplates.map((t) => (
                    <button
                      key={t.code}
                      onClick={() => {
                        setSelectedCode(t.code);
                        setFieldValues({});
                      }}
                      className={`w-full text-left px-3.5 py-2.5 rounded-xl border text-xs transition cursor-pointer flex items-center justify-between ${
                        selectedCode === t.code
                          ? "bg-sky-500/15 border-sky-500/40 text-sky-600 dark:text-sky-300 font-semibold"
                          : "bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800 hover:border-slate-700"
                      }`}
                    >
                      <span>{t.name}</span>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                          t.mode === "native_api"
                            ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300"
                            : "bg-amber-100 text-amber-900 dark:bg-amber-500/25 dark:text-amber-200"
                        }`}
                      >
                        {t.mode === "native_api" ? tr(lang, "Direkt-API", "Direct API") : tr(lang, "CNAME-Delegation", "CNAME Delegation")}
                      </span>
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <div className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-2">
                  {tr(lang, "Globale DNS-01 APIs (Cloudflare, Route53, Hetzner, …)", "Global DNS-01 APIs (Cloudflare, Route53, Hetzner, …)")}
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                  {otherTemplates.map((t) => (
                    <button
                      key={t.code}
                      onClick={() => {
                        setSelectedCode(t.code);
                        setFieldValues({});
                      }}
                      className={`text-left px-3 py-2 rounded-xl border text-xs transition cursor-pointer ${
                        selectedCode === t.code
                          ? "bg-sky-500/15 border-sky-500/40 text-sky-600 dark:text-sky-300 font-semibold"
                          : "bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800 hover:border-slate-700"
                      }`}
                    >
                      {t.name}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {/* Right: Dynamic Template Form OR Swiss CNAME Guide */}
            <div className="lg:col-span-7 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-5">
              {activeTemplate && (
                <>
                  <div>
                    <div className="flex items-center gap-2">
                      <h3 className="text-lg font-bold">{activeTemplate.name}</h3>
                      <span className="px-2 py-0.5 text-[11px] rounded-full bg-sky-500/15 text-sky-400 font-semibold">
                        {activeTemplate.mode === "native_api" ? "Native Go DNS-01 API" : tr(lang, "CNAME-Delegations-Assistent", "CNAME Delegation Wizard")}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 mt-1">{activeTemplate.summary}</p>
                  </div>

                  {activeTemplate.panel_steps && activeTemplate.panel_steps.length > 0 && (
                    <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-2">
                      <div className="text-xs font-semibold text-sky-400 flex items-center gap-1.5">
                        <Sparkles className="w-3.5 h-3.5" /> {tr(lang, "Anleitung für", "Guide for")} {activeTemplate.name}:
                      </div>
                      <ol className="list-decimal list-inside text-xs text-slate-600 dark:text-slate-300 space-y-1.5">
                        {activeTemplate.panel_steps.map((step, idx) => (
                          <li key={idx}>{step}</li>
                        ))}
                      </ol>
                    </div>
                  )}

                  {activeTemplate.mode === "native_api" ? (
                    <form onSubmit={handleSaveProvider} className="space-y-3.5">
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div>
                          <label className="block text-xs font-medium mb-1">{tr(lang, "Anzeigename in AutoCert *", "Display Name in AutoCert *")}</label>
                          <input
                            value={provName}
                            onChange={(e) => setProvName(e.target.value)}
                            required
                            placeholder={`${tr(lang, "z. B.", "e.g.")} ${activeTemplate.name} Prod`}
                            className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                          />
                        </div>
                        <div>
                          <label className="block text-xs font-medium mb-1">
                            {tr(lang, "Isolierte CNAME-Challenge-Zone", "Isolated CNAME Challenge Zone")} <span className="text-slate-500">(optional)</span>
                          </label>
                          <input
                            value={aliasDomain}
                            onChange={(e) => setAliasDomain(e.target.value)}
                            placeholder="acme-auth.example.com"
                            className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                          />
                        </div>
                      </div>

                      {activeTemplate.fields.map((f) => (
                        <div key={f.key}>
                          <label className="block text-xs font-medium mb-1">
                            {f.label} {f.required && "*"}
                          </label>
                          <input
                            type={f.secret ? "password" : "text"}
                            value={fieldValues[f.key] || ""}
                            onChange={(e) => setFieldValues((prev) => ({ ...prev, [f.key]: e.target.value }))}
                            required={f.required}
                            placeholder={f.placeholder}
                            className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                          />
                        </div>
                      ))}

                      <button
                        type="submit"
                        disabled={busy}
                        className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
                      >
                        {tr(lang, "DNS-01 Provider speichern", "Save DNS-01 Provider")}
                      </button>
                    </form>
                  ) : (
                    <div className="p-4 rounded-xl bg-amber-50 dark:bg-slate-800/90 border border-amber-400/70 dark:border-amber-500/50 text-xs text-slate-900 dark:text-slate-100 space-y-2 leading-relaxed">
                      <strong className="block text-amber-900 dark:text-amber-300 text-sm">
                        {tr(lang, `So funktioniert die sichere CNAME-Kopplung für ${activeTemplate.name}:`, `How secure CNAME delegation works for ${activeTemplate.name}:`)}
                      </strong>
                      <p>
                        {tr(
                          lang,
                          "1. Lege einmalig einen API-fähigen Challenge-Provider an (z. B. Infomaniak, Hetzner, Cloudflare) und trage deine Challenge-Zone (z. B. acme-auth.example.com) ins Feld Isolierte CNAME-Challenge-Zone ein.",
                          "1. Configure an API-capable challenge provider once (e.g. Cloudflare, Hetzner, Infomaniak) and enter your challenge zone (e.g. acme-auth.example.com) in Isolated CNAME Challenge Zone."
                        )}
                      </p>
                      <p>
                        {tr(
                          lang,
                          `2. Berechne und prüfe unten im Live-CNAME-Rechner den exakten CNAME-Eintrag für deine Domain bei ${activeTemplate.name}.`,
                          `2. Calculate and verify the exact CNAME record for your domain at ${activeTemplate.name} using the Live CNAME Calculator below.`
                        )}
                      </p>
                    </div>
                  )}
                </>
              )}
            </div>
          </div>

          {/* Interactive CNAME Delegation Calculator & Live DNS Tester */}
          <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-base font-bold flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-emerald-400" /> {tr(lang, "Interaktiver CNAME-Delegations-Rechner & Live-DNS-Prüfer", "Interactive CNAME Delegation Calculator & Live DNS Checker")}
                </h3>
                <p className="text-xs text-slate-400">
                  {tr(
                    lang,
                    "Berechnet den exakten DNS-Eintrag für Hostpoint, cyon, Metanet, Hoststar oder beliebige Hauptzonen und prüft ihn live im öffentlichen DNS.",
                    "Calculates the exact DNS record for domains without direct API access and verifies it live in public DNS."
                  )}
                </p>
              </div>
              <button
                onClick={handleCheckCNAME}
                disabled={busy}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer"
              >
                <Search className="w-3.5 h-3.5" /> {tr(lang, "DNS / CNAME jetzt live prüfen", "Check DNS / CNAME Live")}
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium mb-1">{tr(lang, "Zieldomain (z. B. app.example.org)", "Target Domain (e.g. app.example.org)")}</label>
                <input
                  value={testDomain}
                  onChange={(e) => setTestDomain(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">
                  Deine API-gesteuerte Challenge-Zone (leer = Direktmodus)
                </label>
                <input
                  value={testAlias}
                  onChange={(e) => setTestAlias(e.target.value)}
                  placeholder="acme-auth.example.com"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                />
              </div>
            </div>

            <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 flex items-center justify-between gap-4 text-xs font-mono text-sky-300">
              <div className="overflow-x-auto">
                _acme-challenge.{cleanCustDom}. &nbsp; IN &nbsp; CNAME &nbsp;{" "}
                <ArrowRight className="inline w-3.5 h-3.5 text-slate-500 mx-1" /> &nbsp; {computedTarget}.
              </div>
              <button
                onClick={() => {
                  navigator.clipboard.writeText(`_acme-challenge.${cleanCustDom}. 600 IN CNAME ${computedTarget}.`);
                  pushToast("ok", "CNAME-Zeile kopiert.");
                }}
                className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 shrink-0 cursor-pointer"
              >
                <Copy className="w-3.5 h-3.5" />
              </button>
            </div>

            {cnameDiag && (
              <div
                className={`p-3.5 rounded-xl border text-xs flex items-start gap-2.5 ${
                  cnameDiag.delegation_ready
                    ? "bg-emerald-50 dark:bg-emerald-950/70 border-emerald-400 dark:border-emerald-500/40 text-emerald-950 dark:text-emerald-100"
                    : "bg-amber-50 dark:bg-slate-800/90 border-amber-400/70 dark:border-amber-500/50 text-slate-900 dark:text-slate-100"
                }`}
              >
                {cnameDiag.delegation_ready ? (
                  <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-600 dark:text-emerald-400" />
                ) : (
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
                )}
                <div>
                  <div className="font-semibold">{cnameDiag.message}</div>
                  {cnameDiag.observed_cname && (
                    <div className="mt-1 font-mono opacity-90">Aktuell im DNS beobachtet: {cnameDiag.observed_cname}</div>
                  )}
                </div>
              </div>
            )}
          </div>

          {/* Grafische Erklärung: Direkt-API vs. CNAME-Delegation */}
          <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-bold flex items-center gap-2">
                <Globe className="w-4 h-4 text-sky-500" />
                {tr(lang, "Wie funktioniert DNS-01? (Direkt-API vs. CNAME-Delegation)", "How Does DNS-01 Work? (Direct API vs. CNAME Delegation)")}
              </h3>
              <span className="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
                {tr(lang, "Kein Port 80/443 eingehend nötig", "No Inbound Port 80/443 Needed")}
              </span>
            </div>
            <div className="overflow-x-auto">
              <svg viewBox="0 0 920 155" className="w-full min-w-[680px] h-auto select-none">
                <defs>
                  <marker id="dnsArr" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
                    <path d="M0,0 L7,3.5 L0,7 Z" fill="#0284c7" />
                  </marker>
                  <marker id="dnsArrG" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
                    <path d="M0,0 L7,3.5 L0,7 Z" fill="#059669" />
                  </marker>
                </defs>
                <rect x="12" y="20" width="205" height="112" rx="12" className="fill-sky-50 dark:fill-sky-950/40 stroke-sky-500" strokeWidth="1.6" />
                <text x="26" y="45" className="fill-sky-800 dark:fill-sky-200 text-[12px] font-bold">AutoCert Server</text>
                <text x="26" y="65" className="fill-slate-600 dark:fill-slate-400 text-[10px]">{tr(lang, "Ausgehend :443 HTTPS", "Outbound :443 HTTPS")}</text>
                <text x="26" y="84" className="fill-slate-700 dark:fill-slate-300 text-[10px]">1. {tr(lang, "TXT-Challenge via API setzen", "Set TXT challenge via API")}</text>
                <text x="26" y="101" className="fill-slate-700 dark:fill-slate-300 text-[10px]">2. {tr(lang, "ACME CA prüft TXT-Record", "ACME CA verifies TXT record")}</text>
                <text x="26" y="118" className="fill-slate-700 dark:fill-slate-300 text-[10px]">3. {tr(lang, "Wildcard-Cert empfangen", "Receive wildcard certificate")}</text>

                <rect x="295" y="12" width="305" height="58" rx="10" className="fill-emerald-50/70 dark:fill-emerald-950/20 stroke-emerald-500/70" />
                <text x="310" y="33" className="fill-emerald-800 dark:fill-emerald-300 text-[11px] font-bold">
                  {tr(lang, "Weg A: Direkt-API (Cloudflare, Route53, Hetzner…)", "Path A: Direct API (Cloudflare, Route53, Hetzner…)")}
                </text>
                <text x="310" y="51" className="fill-slate-600 dark:fill-slate-400 text-[10px] font-mono">_acme-challenge.app.example.org → TXT</text>

                <rect x="295" y="82" width="305" height="60" rx="10" className="fill-amber-50/70 dark:fill-amber-950/20 stroke-amber-500/70" />
                <text x="310" y="102" className="fill-amber-800 dark:fill-amber-300 text-[11px] font-bold">
                  {tr(lang, "Weg B: CNAME-Delegation (DNS-Provider ohne API)", "Path B: CNAME Delegation (DNS Providers without API)")}
                </text>
                <text x="310" y="119" className="fill-slate-700 dark:fill-slate-300 text-[10px] font-mono">_acme-challenge.app.example.org (CNAME)</text>
                <text x="310" y="133" className="fill-slate-500 dark:fill-slate-400 text-[10px] font-mono">↳ acme.example.com (AutoCert API-Zone)</text>

                <rect x="680" y="20" width="225" height="112" rx="12" className="fill-slate-100 dark:fill-slate-950 stroke-slate-300 dark:stroke-slate-700" />
                <text x="696" y="45" className="fill-slate-800 dark:fill-slate-100 text-[12px] font-bold">Let&apos;s Encrypt / ZeroSSL</text>
                <text x="696" y="66" className="fill-slate-600 dark:fill-slate-400 text-[10px]">{tr(lang, "Fragt öffentliches DNS ab,", "Queries public DNS,")}</text>
                <text x="696" y="82" className="fill-slate-600 dark:fill-slate-400 text-[10px]">{tr(lang, "folgt CNAME automatisch.", "follows CNAME automatically.")}</text>
                <text x="696" y="106" className="fill-emerald-700 dark:fill-emerald-400 text-[10px] font-semibold">✓ {tr(lang, "Funktioniert auch für Intranet-Server", "Works for internal-only servers")}</text>

                <line x1="217" y1="54" x2="291" y2="41" stroke="#059669" strokeWidth="1.8" markerEnd="url(#dnsArrG)" />
                <line x1="217" y1="95" x2="291" y2="110" stroke="#0284c7" strokeWidth="1.8" markerEnd="url(#dnsArr)" />
                <line x1="600" y1="41" x2="676" y2="58" stroke="#059669" strokeWidth="1.8" markerEnd="url(#dnsArrG)" />
                <line x1="600" y1="112" x2="676" y2="90" stroke="#0284c7" strokeWidth="1.8" markerEnd="url(#dnsArr)" />
              </svg>
            </div>
          </div>
        </div>
      )}

      {/* ==================== SUB-TAB 2: PUBLIC ACME ACCOUNTS ==================== */}
      {subTab === "accounts" && (
        <div className="grid grid-cols-1 lg:grid-cols-5 gap-6">
          <div className="lg:col-span-2 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <h3 className="text-base font-bold mb-1 flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-sky-400" /> {tr(lang, "Öffentlichen CA-Account anlegen", "Create Public CA Account")}
            </h3>
            <p className="text-xs text-slate-400 mb-4">
              {tr(
                lang,
                "AutoCert generiert automatisch ein dediziertes ECDSA P-256 Account-Schlüsselpaar im Mandanten-Vault.",
                "AutoCert automatically generates a dedicated ECDSA P-256 account key pair in the tenant vault."
              )}
            </p>
            <form onSubmit={handleCreateAccount} className="space-y-3.5">
              <div>
                <label className="block text-xs font-medium mb-1">{tr(lang, "CA-Vorlage wählen", "Select CA Template")}</label>
                <select
                  value={accPreset}
                  onChange={(e) => {
                    const v = e.target.value;
                    setAccPreset(v);
                    if (v === "letsencrypt_staging") setAccName("Let's Encrypt Staging (Test)");
                    if (v === "letsencrypt_prod") setAccName("Let's Encrypt Production");
                    if (v === "zerossl") setAccName("ZeroSSL (90d DV)");
                    if (v === "google_trust") setAccName("Google Trust Services");
                    if (v === "custom") setAccName("SwissSign / Sectigo / DigiCert ACME");
                  }}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  <option value="letsencrypt_staging">{tr(lang, "Let's Encrypt – Staging (Empfohlen zum Testen)", "Let's Encrypt – Staging (Recommended for Testing)")}</option>
                  <option value="letsencrypt_prod">{tr(lang, "Let's Encrypt – Production (Kostenlos)", "Let's Encrypt – Production (Free)")}</option>
                  <option value="zerossl">{tr(lang, "ZeroSSL (mit EAB)", "ZeroSSL (with EAB)")}</option>
                  <option value="google_trust">{tr(lang, "Google Trust Services (mit EAB)", "Google Trust Services (with EAB)")}</option>
                  <option value="custom">{tr(lang, "Eigene / Kommerzielle CA (SwissSign, Sectigo, DigiCert)", "Custom / Commercial CA (SwissSign, Sectigo, DigiCert)")}</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">{tr(lang, "Bezeichnung *", "Name *")}</label>
                <input
                  value={accName}
                  onChange={(e) => setAccName(e.target.value)}
                  required
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
              </div>
              {accPreset === "custom" && (
                <div>
                  <label className="block text-xs font-medium mb-1">ACME Directory URL *</label>
                  <input
                    value={accCustomURL}
                    onChange={(e) => setAccCustomURL(e.target.value)}
                    required
                    placeholder="https://acme.swisssign.com/directory"
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                  />
                </div>
              )}
              <div>
                <label className="block text-xs font-medium mb-1">Kontakt-E-Mail (für Ablaufwarnungen der CA) *</label>
                <input
                  type="email"
                  value={accEmail}
                  onChange={(e) => setAccEmail(e.target.value)}
                  required
                  placeholder="pki@firma.ch"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
              </div>
              {(accPreset === "zerossl" || accPreset === "google_trust" || accPreset === "custom") && (
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs font-medium mb-1">EAB Key ID (KID)</label>
                    <input
                      value={accEabKID}
                      onChange={(e) => setAccEabKID(e.target.value)}
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium mb-1">EAB HMAC Key</label>
                    <input
                      type="password"
                      value={accEabHMAC}
                      onChange={(e) => setAccEabHMAC(e.target.value)}
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                    />
                  </div>
                </div>
              )}
              <button
                type="submit"
                disabled={busy}
                className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
              >
                CA-Account erstellen
              </button>
            </form>
          </div>

          <div className="lg:col-span-3 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <h3 className="text-base font-bold mb-3">Hinterlegte ACME-Accounts ({accounts.length})</h3>
            {accounts.length === 0 ? (
              <p className="text-sm text-slate-400">Noch kein öffentlicher CA-Account vorhanden.</p>
            ) : (
              <div className="space-y-3">
                {accounts.map((a) => (
                  <div
                    key={a.id}
                    className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4"
                  >
                    <div>
                      <div className="font-semibold text-sm">{a.name}</div>
                      <div className="text-xs font-mono text-sky-400 mt-0.5">{a.directory_url}</div>
                      <div className="text-xs text-slate-500 mt-1">
                        Kontakt: {a.email} {a.eab_kid ? `· EAB KID: ${a.eab_kid}` : ""}
                      </div>
                    </div>
                    {can("manage_pki") && (
                    <button
                      onClick={() => handleDeleteAccount(a.id)}
                      className="p-2 rounded-lg hover:bg-rose-500/20 text-rose-400 cursor-pointer"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
)}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* ==================== SUB-TAB 3: ORDER PUBLIC CERT ==================== */}
      {subTab === "order" && (
        <div className="max-w-3xl p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
          <div>
            <h3 className="text-lg font-bold">Öffentliches FQDN- oder Wildcard-Zertifikat per DNS-01 anfordern</h3>
            <p className="text-xs text-slate-400 mt-1">
              Setzt vollautomatisch den <code>_acme-challenge</code> TXT-Record beim gewählten DNS-Provider (bzw. in
              deiner isolierten CNAME-Challenge-Zone), wartet auf die Propagation, bezieht das Zertifikat ausgehend auf
              Port 443 und räumt den TXT-Record wieder auf.
            </p>
          </div>

          {accounts.length === 0 || providers.length === 0 ? (
            <div className="p-4 rounded-xl bg-amber-50 dark:bg-slate-800/90 border border-amber-400/70 dark:border-amber-500/50 text-xs text-slate-900 dark:text-slate-100 leading-relaxed">
              Bitte lege zuerst unter Reiter <strong>1. DNS-01 Provider</strong> mindestens einen API-Provider und unter{" "}
              <strong>2. Öffentliche CAs</strong> mindestens einen ACME-Account an.
            </div>
          ) : (
            <form onSubmit={handleOrderPublicCert} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium mb-1">Öffentlicher CA-Account *</label>
                  <select
                    value={ordAccId}
                    onChange={(e) => setOrdAccId(e.target.value)}
                    required
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  >
                    {accounts.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium mb-1">DNS-01 API-Provider *</label>
                  <select
                    value={ordDnsId}
                    onChange={(e) => setOrdDnsId(e.target.value)}
                    required
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  >
                    {providers.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name} ({p.provider_code})
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium mb-1">Interne Bezeichnung *</label>
                  <input
                    value={ordName}
                    onChange={(e) => setOrdName(e.target.value)}
                    required
                    placeholder="z. B. Wildcard Firma.ch"
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium mb-1">Schlüsselalgorithmus</label>
                  <select
                    value={ordKeyAlg}
                    onChange={(e) => setOrdKeyAlg(e.target.value)}
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  >
                    <option value="ECDSA-P256">ECDSA P-256 (Modern &amp; schnell)</option>
                    <option value="ECDSA-P384">ECDSA P-384</option>
                    <option value="RSA-4096">RSA 4096 (Maximale Kompatibilität)</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium mb-1">
                  Hauptdomain / Wildcard (Common Name, z. B. <code>*.firma.ch</code> oder <code>mail.firma.ch</code>) *
                </label>
                <input
                  value={ordCN}
                  onChange={(e) => setOrdCN(e.target.value)}
                  required
                  placeholder="*.firma.ch"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                />
              </div>

              <div>
                <label className="block text-xs font-medium mb-1">
                  Weitere SAN-Domains <span className="text-slate-500">(optional, kommagetrennt, z. B. firma.ch)</span>
                </label>
                <input
                  value={ordSANs}
                  onChange={(e) => setOrdSANs(e.target.value)}
                  placeholder="firma.ch, vpn.firma.ch"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                />
              </div>

              <button
                type="submit"
                disabled={busy}
                className="w-full py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-sm font-semibold cursor-pointer"
              >
                {busy ? "Führe ACME DNS-01 Validierung durch..." : "Zertifikat jetzt ausgehend per DNS-01 beziehen"}
              </button>
            </form>
          )}
        </div>
      )}
    </div>
  );
}
