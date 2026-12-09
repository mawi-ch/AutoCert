import React, { useState } from "react";
import { Lock, Trash2 } from "lucide-react";
import { apiRequest } from "../../../api";
import { useI18n } from "../../../i18n";
import { useConfirm } from "../../../components/ConfirmDialog";
import { CopyButton } from "../../../components/CopyButton";
import { Field } from "../../../components/Field";
import { plainInputProps } from "../../../lib/noAutofill";
import { useModulesCtx } from "../ModulesContext";
import { btn, card, input, pill } from "../labels";
import type { TrustedKey } from "../types";

/** Publisher keys: the built-in official key (read-only) and keys added by the superadmin. */
export function KeysTab() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const { keys, busy, run } = useModulesCtx();
  const [keyName, setKeyName] = useState("");
  const [keyHex, setKeyHex] = useState("");

  async function addKey(e: React.FormEvent) {
    e.preventDefault();
    const name = keyName;
    const ok = await run(
      () => apiRequest("/api/v1/modules/keys", { method: "POST", body: { name, public_key_hex: keyHex } }),
      t("system.modKeyAdded", { name }),
    );
    if (ok) {
      setKeyName("");
      setKeyHex("");
    }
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

  return (
    <div className={`${card} space-y-4`}>
      <p className="text-sm text-slate-600 dark:text-slate-300 break-words">{t("system.modKeysHint")}</p>
      <ul className="space-y-2">
        {keys.map((k) => (
          <li
            key={k.id}
            className="flex items-center justify-between gap-3 px-3 py-2.5 rounded-xl border border-slate-200 dark:border-slate-800 text-xs min-w-0"
          >
            <span className="min-w-0 space-y-0.5">
              <span className="flex flex-wrap items-center gap-1.5 font-semibold">
                {k.name}
                {k.builtin && (
                  <span className={`${pill} bg-sky-500/15 text-sky-800 dark:text-sky-300`}>
                    <Lock className="w-3 h-3" aria-hidden="true" /> {t("system.modKeyBuiltin")}
                  </span>
                )}
              </span>
              <span className="block font-mono break-all text-slate-500 dark:text-slate-400">{k.public_key_hex}</span>
            </span>
            <span className="flex items-center gap-1 shrink-0">
              <CopyButton text={k.public_key_hex} />
              {!k.builtin && (
                <button
                  type="button"
                  onClick={() => void removeKey(k)}
                  aria-label={t("system.modKeyRemoveTitle", { name: k.name })}
                  className="p-1.5 rounded-lg text-rose-700 dark:text-rose-300 hover:bg-rose-500/10 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              )}
            </span>
          </li>
        ))}
      </ul>
      <form onSubmit={addKey} autoComplete="off" className="grid grid-cols-1 sm:grid-cols-[1fr_2fr_auto] gap-2 items-end">
        <Field label={t("system.modKeyName")}>
          <input value={keyName} onChange={(e) => setKeyName(e.target.value)} required {...plainInputProps} className={input} />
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
        <button type="submit" disabled={busy} className={`${btn} bg-sky-600 hover:bg-sky-500 text-white h-[38px]`}>
          {t("system.modKeyAdd")}
        </button>
      </form>
    </div>
  );
}
