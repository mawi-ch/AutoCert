import React, { useCallback, useEffect, useState } from "react";
import {
  BadgeCheck,
  Github,
  KeyRound,
  Power,
  PowerOff,
  Puzzle,
  ShieldAlert,
  Trash2,
  Upload,
} from "lucide-react";
import { apiRequest } from "../../api";
import { useApp } from "../../app/AppContext";
import { currentLang, useI18n } from "../../i18n";
import { useConfirm } from "../../components/ConfirmDialog";
import { Field } from "../../components/Field";
import { plainInputProps } from "../../lib/noAutofill";

interface StepInfo {
  action: string;
  name: string;
  method: string;
  path: string;
  headers?: string[];
  has_body: boolean;
  uses: string[];
}
interface ModuleItem {
  id: string;
  kind: "target" | "dns";
  version: string;
  name: string;
  publisher: string;
  description: string;
  readme?: string;
  sha256: string;
  signed: boolean;
  signed_by?: string;
  status: "inactive" | "active" | "update_pending";
  active_version?: string;
  needs_private_key: boolean;
  base_url?: string;
  fields: string[] | null;
  steps: StepInfo[] | null;
  usage: number;
  source: string;
  installed_by: string;
  installed_at: string;
}
interface TrustedKey {
  id: string;
  name: string;
  public_key_hex: string;
  added_by: string;
  added_at: string;
}

const card =
  "p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800";
const input =
  "w-full min-w-0 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm";
const btn =
  "inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-semibold cursor-pointer disabled:opacity-40";

/** Erweiterungsmodule (Zielsysteme und DNS-Provider) installieren, prüfen und freigeben – nur GlobalSuperAdmin. */
export function ModulesView() {
  const { t } = useI18n();
  const { pushToast } = useApp();
  const confirm = useConfirm();
  const [mods, setMods] = useState<ModuleItem[]>([]);
  const [keys, setKeys] = useState<TrustedKey[]>([]);
  const [busy, setBusy] = useState(false);
  const [repo, setRepo] = useState("");
  const [tag, setTag] = useState("");
  const [keyName, setKeyName] = useState("");
  const [keyHex, setKeyHex] = useState("");

  const load = useCallback(async () => {
    try {
      const r = await apiRequest<{ modules: ModuleItem[]; keys: TrustedKey[] }>(
        "/api/v1/modules",
      );
      setMods(r.modules ?? []);
      setKeys(r.keys ?? []);
    } catch (e) {
      pushToast("err", (e as Error).message);
    }
  }, [pushToast]);
  useEffect(() => {
    void load();
  }, [load]);

  async function run(fn: () => Promise<unknown>, ok: string) {
    setBusy(true);
    try {
      await fn();
      pushToast("ok", ok);
      await load();
    } catch (e) {
      pushToast("err", (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function upload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    const buf = new Uint8Array(await file.arrayBuffer());
    let bin = "";
    for (let i = 0; i < buf.length; i += 0x8000)
      bin += String.fromCharCode(...buf.subarray(i, i + 0x8000));
    await run(
      () =>
        apiRequest("/api/v1/modules/upload", {
          method: "POST",
          body: { zip_base64: btoa(bin) },
        }),
      t("system.modInstalled", { name: file.name }),
    );
  }

  async function importGitHub(e: React.FormEvent) {
    e.preventDefault();
    await run(
      () =>
        apiRequest("/api/v1/modules/import", {
          method: "POST",
          body: { repo, tag },
        }),
      t("system.modInstalled", { name: `${repo}@${tag}` }),
    );
  }

  async function activate(m: ModuleItem) {
    const res = await confirm({
      title: t("system.modActivateTitle", { name: m.name }),
      message: (
        <div className="space-y-2">
          <p>
            {m.base_url
              ? t("system.modActivateMessage", {
                  count: m.steps?.length ?? 0,
                  host: m.base_url,
                })
              : t("system.modActivateMessageField", {
                  count: m.steps?.length ?? 0,
                })}
          </p>
          {m.needs_private_key && (
            <p className="font-semibold text-rose-700 dark:text-rose-300">
              {t("system.modPrivateKeyWarning")}
            </p>
          )}
          {!m.signed && (
            <p className="font-semibold text-amber-700 dark:text-amber-300">
              {t("system.modUnsignedWarning")}
            </p>
          )}
        </div>
      ),
      confirmLabel: t("system.modActivate"),
      danger: !m.signed || m.needs_private_key,
      requireText: m.signed ? undefined : m.id,
    });
    if (!res.ok) return;
    await run(
      () =>
        apiRequest(`/api/v1/modules/${m.id}/activate`, {
          method: "POST",
          body: { confirm_unsigned: !m.signed },
        }),
      t("system.modActivated", { name: m.name }),
    );
  }

  async function deactivate(m: ModuleItem, remove: boolean) {
    const res = await confirm({
      title: remove
        ? t("system.modRemoveTitle", { name: m.name })
        : t("system.modDeactivateTitle", { name: m.name }),
      message: t("system.modDeactivateMessage"),
      confirmLabel: remove ? t("system.modRemove") : t("system.modDeactivate"),
    });
    if (!res.ok) return;
    await run(
      () =>
        apiRequest(
          remove
            ? `/api/v1/modules/${m.id}`
            : `/api/v1/modules/${m.id}/deactivate`,
          { method: remove ? "DELETE" : "POST" },
        ),
      remove
        ? t("system.modRemoved", { name: m.name })
        : t("system.modDeactivated", { name: m.name }),
    );
  }

  async function addKey(e: React.FormEvent) {
    e.preventDefault();
    await run(
      async () => {
        await apiRequest("/api/v1/modules/keys", {
          method: "POST",
          body: { name: keyName, public_key_hex: keyHex },
        });
        setKeyName("");
        setKeyHex("");
      },
      t("system.modKeyAdded", { name: keyName }),
    );
  }

  async function removeKey(k: TrustedKey) {
    const res = await confirm({
      title: t("system.modKeyRemoveTitle", { name: k.name }),
      message: t("system.modKeyRemoveMessage"),
      confirmLabel: t("system.modRemove"),
    });
    if (!res.ok) return;
    await run(
      () => apiRequest(`/api/v1/modules/keys/${k.id}`, { method: "DELETE" }),
      t("system.modKeyRemoved", { name: k.name }),
    );
  }

  const status = {
    inactive: {
      label: t("system.modStatusInactive"),
      cls: "bg-slate-500/15 text-slate-700 dark:text-slate-300",
    },
    active: {
      label: t("system.modStatusActive"),
      cls: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
    },
    update_pending: {
      label: t("system.modStatusUpdate"),
      cls: "bg-amber-500/15 text-amber-800 dark:text-amber-300",
    },
  };

  return (
    <div className="space-y-5">
      <div className="min-w-0">
        <h2 className="text-2xl font-bold tracking-tight flex items-center gap-2.5 break-words">
          <Puzzle
            className="w-6 h-6 text-sky-500 shrink-0"
            aria-hidden="true"
          />{" "}
          {t("system.modTitle")}
        </h2>
        <p className="text-sm text-slate-600 dark:text-slate-300 break-words">
          {t("system.modIntro")}
        </p>
      </div>

      <section
        className={`${card} grid grid-cols-1 lg:grid-cols-2 gap-5`}
        aria-labelledby="mod-install"
      >
        <h3 id="mod-install" className="sr-only">
          {t("system.modInstall")}
        </h3>
        <div className="space-y-2 min-w-0">
          <h4 className="text-sm font-semibold flex items-center gap-2">
            <Upload className="w-4 h-4" aria-hidden="true" />{" "}
            {t("system.modUpload")}
          </h4>
          <p className="text-xs text-slate-600 dark:text-slate-300">
            {t("system.modUploadHint")}
          </p>
          <label
            className={`${btn} bg-sky-600 hover:bg-sky-500 text-white w-fit focus-within:ring-2 focus-within:ring-sky-400`}
          >
            <Upload className="w-3.5 h-3.5" aria-hidden="true" />{" "}
            {t("system.modChooseZip")}
            <input
              type="file"
              accept=".zip,application/zip"
              onChange={upload}
              disabled={busy}
              className="sr-only"
            />
          </label>
        </div>
        <form
          onSubmit={importGitHub}
          autoComplete="off"
          className="space-y-2 min-w-0"
        >
          <h4 className="text-sm font-semibold flex items-center gap-2">
            <Github className="w-4 h-4" aria-hidden="true" />{" "}
            {t("system.modGitHub")}
          </h4>
          <p className="text-xs text-slate-600 dark:text-slate-300">
            {t("system.modGitHubHint")}
          </p>
          <div className="grid grid-cols-1 sm:grid-cols-[2fr_1fr_auto] gap-2 items-end">
            <Field label={t("system.modRepo")}>
              <input
                value={repo}
                onChange={(e) => setRepo(e.target.value)}
                required
                placeholder="owner/autocert-module-x"
                {...plainInputProps}
                className={`${input} font-mono`}
              />
            </Field>
            <Field label={t("system.modTag")}>
              <input
                value={tag}
                onChange={(e) => setTag(e.target.value)}
                required
                placeholder="v1.0.0"
                {...plainInputProps}
                className={`${input} font-mono`}
              />
            </Field>
            <button
              type="submit"
              disabled={busy}
              className={`${btn} bg-sky-600 hover:bg-sky-500 text-white h-[38px]`}
            >
              {t("system.modImport")}
            </button>
          </div>
        </form>
      </section>

      <section aria-labelledby="mod-list" className="space-y-3">
        <h3 id="mod-list" className="text-lg font-semibold">
          {t("system.modInstalledTitle")}
        </h3>
        {mods.length === 0 && (
          <p className="text-sm text-slate-500 dark:text-slate-400">
            {t("system.modEmpty")}
          </p>
        )}
        {mods.map((m) => (
          <article key={m.id} className={`${card} space-y-3 min-w-0`}>
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0">
                <h4 className="font-semibold break-words">
                  {m.name}{" "}
                  <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
                    {m.version}
                  </span>
                </h4>
                <p className="font-mono text-xs text-slate-500 dark:text-slate-400 break-all">
                  {m.id}
                </p>
                <p className="text-sm text-slate-600 dark:text-slate-300 break-words mt-1">
                  {m.description}
                </p>
              </div>
              <div className="flex flex-wrap gap-1.5 text-[11px] font-semibold">
                <span className="px-2 py-0.5 rounded-full bg-sky-500/15 text-sky-800 dark:text-sky-300">
                  {m.kind === "dns"
                    ? t("system.modKindDns")
                    : t("system.modKindTarget")}
                </span>
                <span
                  className={`px-2 py-0.5 rounded-full ${status[m.status].cls}`}
                >
                  {status[m.status].label}
                </span>
                {m.signed ? (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
                    <BadgeCheck className="w-3 h-3" aria-hidden="true" />{" "}
                    {t("system.modSignedBy", { name: m.signed_by ?? "" })}
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-800 dark:text-amber-300">
                    <ShieldAlert className="w-3 h-3" aria-hidden="true" />{" "}
                    {t("system.modUnsigned")}
                  </span>
                )}
              </div>
            </div>
            {m.status === "update_pending" && (
              <p className="text-xs text-amber-800 dark:text-amber-300">
                {t("system.modUpdateHint", {
                  active: m.active_version ?? "",
                  next: m.version,
                })}
              </p>
            )}
            {m.needs_private_key && (
              <p className="flex items-start gap-1.5 text-xs font-semibold text-rose-700 dark:text-rose-300">
                <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />{" "}
                {t("system.modPrivateKeyWarning")}
              </p>
            )}

            <details className="rounded-xl border border-slate-200 dark:border-slate-800">
              <summary className="px-3 py-2 text-xs font-semibold cursor-pointer">
                {t("system.modReview")}
              </summary>
              <div className="px-3 pb-3 space-y-3 text-xs">
                <dl className="grid grid-cols-1 sm:grid-cols-[max-content_1fr] gap-x-4 gap-y-1">
                  <dt className="text-slate-500 dark:text-slate-400">
                    {t("system.modPublisher")}
                  </dt>
                  <dd className="break-words">{m.publisher}</dd>
                  <dt className="text-slate-500 dark:text-slate-400">
                    {t("system.modHost")}
                  </dt>
                  <dd className="font-mono break-all">
                    {m.base_url || t("system.modHostFromField")}
                  </dd>
                  <dt className="text-slate-500 dark:text-slate-400">
                    {t("system.modFields")}
                  </dt>
                  <dd className="font-mono break-all">
                    {(m.fields ?? []).join(", ")}
                  </dd>
                  <dt className="text-slate-500 dark:text-slate-400">
                    SHA-256
                  </dt>
                  <dd className="font-mono break-all">{m.sha256}</dd>
                  <dt className="text-slate-500 dark:text-slate-400">
                    {t("system.modSource")}
                  </dt>
                  <dd className="font-mono break-all">
                    {m.source} · {m.installed_by} ·{" "}
                    {new Date(m.installed_at).toLocaleString(currentLang())}
                  </dd>
                  <dt className="text-slate-500 dark:text-slate-400">
                    {t("system.modUsage")}
                  </dt>
                  <dd>{m.usage || t("system.modUnused")}</dd>
                </dl>
                <div className="sm:overflow-x-auto">
                  <table className="block sm:table w-full text-left">
                    <caption className="sr-only">
                      {t("system.modSteps")}
                    </caption>
                    <thead className="hidden sm:table-header-group text-slate-500 dark:text-slate-400">
                      <tr>
                        <th className="py-1 pr-3 font-medium">
                          {t("system.modStepAction")}
                        </th>
                        <th className="py-1 pr-3 font-medium">
                          {t("system.modStepRequest")}
                        </th>
                        <th className="py-1 pr-3 font-medium">
                          {t("system.modStepUses")}
                        </th>
                      </tr>
                    </thead>
                    <tbody className="block sm:table-row-group">
                      {(m.steps ?? []).map((s, i) => (
                        <tr
                          key={i}
                          className="block sm:table-row py-2 sm:py-0 space-y-0.5 sm:space-y-0 border-t border-slate-200 dark:border-slate-800 align-top"
                        >
                          <td className="block sm:table-cell sm:py-1.5 pr-3 font-semibold sm:font-normal sm:whitespace-nowrap">
                            {s.action}: {s.name}
                          </td>
                          <td className="block sm:table-cell sm:py-1.5 pr-3 font-mono [overflow-wrap:anywhere] sm:min-w-[12rem]">
                            {s.method} {s.path}
                            {s.headers && s.headers.length > 0 && (
                              <div className="text-slate-500 dark:text-slate-400">
                                {s.headers.join(", ")}
                              </div>
                            )}
                          </td>
                          <td className="block sm:table-cell sm:py-1.5 pr-3 font-mono [overflow-wrap:anywhere]">
                            <span className="sm:hidden font-sans text-slate-500 dark:text-slate-400">
                              {t("system.modStepUses")}:{" "}
                            </span>
                            {s.uses.join(", ")}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                {m.readme && (
                  <pre className="whitespace-pre-wrap break-words p-3 rounded-lg bg-slate-50 dark:bg-slate-950 max-h-64 overflow-auto">
                    {m.readme}
                  </pre>
                )}
              </div>
            </details>

            <div className="flex flex-wrap gap-2">
              {m.status !== "active" && (
                <button
                  type="button"
                  onClick={() => void activate(m)}
                  disabled={busy}
                  className={`${btn} bg-emerald-600 hover:bg-emerald-500 text-white`}
                >
                  <Power className="w-3.5 h-3.5" aria-hidden="true" />{" "}
                  {m.status === "update_pending"
                    ? t("system.modActivateUpdate")
                    : t("system.modActivate")}
                </button>
              )}
              {m.status !== "inactive" && (
                <button
                  type="button"
                  onClick={() => void deactivate(m, false)}
                  disabled={busy || m.usage > 0}
                  title={
                    m.usage > 0
                      ? t("system.modInUse", { count: m.usage })
                      : undefined
                  }
                  className={`${btn} border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800`}
                >
                  <PowerOff className="w-3.5 h-3.5" aria-hidden="true" />{" "}
                  {t("system.modDeactivate")}
                </button>
              )}
              <button
                type="button"
                onClick={() => void deactivate(m, true)}
                disabled={busy || m.usage > 0}
                title={
                  m.usage > 0
                    ? t("system.modInUse", { count: m.usage })
                    : undefined
                }
                className={`${btn} text-rose-700 dark:text-rose-300 hover:bg-rose-500/10`}
              >
                <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />{" "}
                {t("system.modRemove")}
              </button>
              {m.usage > 0 && (
                <span className="self-center text-xs text-slate-500 dark:text-slate-400">
                  {t("system.modInUse", { count: m.usage })}
                </span>
              )}
            </div>
          </article>
        ))}
      </section>

      <section className={`${card} space-y-3`} aria-labelledby="mod-keys">
        <h3 id="mod-keys" className="font-semibold flex items-center gap-2">
          <KeyRound className="w-4 h-4" aria-hidden="true" />{" "}
          {t("system.modKeys")}
        </h3>
        <p className="text-xs text-slate-600 dark:text-slate-300">
          {t("system.modKeysHint")}
        </p>
        {keys.length > 0 && (
          <ul className="space-y-1.5">
            {keys.map((k) => (
              <li
                key={k.id}
                className="flex items-center justify-between gap-3 px-3 py-2 rounded-xl border border-slate-200 dark:border-slate-800 text-xs"
              >
                <span className="min-w-0">
                  <span className="font-semibold">{k.name}</span>{" "}
                  <span className="font-mono break-all text-slate-500 dark:text-slate-400">
                    {k.public_key_hex}
                  </span>
                </span>
                <button
                  type="button"
                  onClick={() => void removeKey(k)}
                  aria-label={t("system.modKeyRemoveTitle", { name: k.name })}
                  className="shrink-0 p-1.5 rounded-lg text-rose-700 dark:text-rose-300 hover:bg-rose-500/10 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              </li>
            ))}
          </ul>
        )}
        <form
          onSubmit={addKey}
          autoComplete="off"
          className="grid grid-cols-1 sm:grid-cols-[1fr_2fr_auto] gap-2 items-end"
        >
          <Field label={t("system.modKeyName")}>
            <input
              value={keyName}
              onChange={(e) => setKeyName(e.target.value)}
              required
              {...plainInputProps}
              className={input}
            />
          </Field>
          <Field label={t("system.modKeyHex")}>
            <input
              value={keyHex}
              onChange={(e) => setKeyHex(e.target.value)}
              required
              pattern="[0-9a-fA-F]{64}"
              {...plainInputProps}
              className={`${input} font-mono`}
            />
          </Field>
          <button
            type="submit"
            disabled={busy}
            className={`${btn} bg-sky-600 hover:bg-sky-500 text-white h-[38px]`}
          >
            {t("system.modKeyAdd")}
          </button>
        </form>
      </section>
    </div>
  );
}
