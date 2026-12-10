import React, { useState } from "react";
import { Share2, Trash2, Send } from "lucide-react";
import { apiRequest } from "../../../api";
import { useI18n } from "../../../i18n";
import { useConfirm } from "../../../components/ConfirmDialog";
import { useCan } from "../../../lib/permissions";
import { useVaultCtx } from "../VaultContext";
import { secretInputProps } from "../../../lib/noAutofill";
import { Field } from "../../../components/Field";

export function VaultCrlPublishersTab() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const {
    cas,
    agents,
    pushToast,
    busy,
    setBusy,
    publishers,
    pubCAId,
    setPubCAId,
    loadExtras,
  } = useVaultCtx();
  const [pubName, setPubName] = useState("");
  const [pubType, setPubType] = useState("smb_share");
  const [relayAgentId, setRelayAgentId] = useState("");
  const [pubFields, setPubFields] = useState<Record<string, string>>({});
  const relayAgents = agents.filter((a) => a.is_site_relay);
  async function handleCreatePublisher(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const cfg: Record<string, unknown> = { ...pubFields };
      if (pubType === "sftp_scp" && pubFields.port)
        cfg.port = Number(pubFields.port);
      await apiRequest("/api/v1/crl-publishers", {
        method: "POST",
        body: {
          ca_id: pubCAId,
          name: pubName,
          publisher_type: pubType,
          relay_agent_id: relayAgentId || undefined,
          config: cfg,
        },
      });
      setPubName("");
      setRelayAgentId("");
      setPubFields({});
      pushToast("ok", t("vault.crlPublisherSaved"));
      await loadExtras();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handlePublishNow(id: string) {
    setBusy(true);
    try {
      const out = await apiRequest<{ message: string }>(
        `/api/v1/crl-publishers/${id}/publish`,
        { method: "POST" },
      );
      pushToast("ok", out.message);
      await loadExtras();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleDeletePublisher(id: string) {
    const name = publishers.find((p) => p.id === id)?.name ?? id;
    const decision = await confirm({
      title: t("vault.deleteCrlPublisher"),
      message: t("vault.removedCrlLongerPushed", { name }),
      confirmLabel: t("common.delete"),
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/crl-publishers/${id}`, { method: "DELETE" });
      pushToast("ok", t("vault.crlPublisherDeleted"));
      await loadExtras();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  const issuingCAs = cas.filter(
    (c) => c.ca_type !== "root" && c.status === "active",
  );
  return (
    <>
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
          <h3 className="text-base font-bold flex items-center gap-2">
            <Share2 className="w-4 h-4 text-sky-500" />{" "}
            {t("vault.addNewCrlPublisher")}
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            {t("vault.automaticallyPushesUpdatedCrls")}
          </p>
          <form onSubmit={handleCreatePublisher} className="space-y-3">
            <div>
              <label className="block text-xs font-medium mb-1">
                {t("vault.issuingSubCa")}
              </label>
              <select
                value={pubCAId}
                onChange={(e) => setPubCAId(e.target.value)}
                required
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              >
                <option value="">{t("common.selectActiveIssuingSub")}</option>
                {issuingCAs.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.common_name} ({c.slug})
                  </option>
                ))}
              </select>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium mb-1">
                  {t("common.name2")}
                </label>
                <input
                  value={pubName}
                  onChange={(e) => setPubName(e.target.value)}
                  required
                  placeholder={t("vault.eGAdCorp")}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">
                  {t("vault.targetType")}
                </label>
                <select
                  value={pubType}
                  onChange={(e) => {
                    setPubType(e.target.value);
                    setPubFields({});
                  }}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  <option value="smb_share">
                    {t("vault.localDirectoryWindowsSmb")}
                  </option>
                  <option value="ad_ldap_cdp">
                    {t("vault.activeDirectoryLdapCdp")}
                  </option>
                  <option value="sftp_scp">{t("vault.sftpScpDmzWeb")}</option>
                  <option value="s3_blob">
                    S3 / MinIO / Azure Blob Storage
                  </option>
                  <option value="webhook_rest">
                    {t("vault.signedRestWebhook")}
                  </option>
                </select>
              </div>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {
                {
                  smb_share: t("vault.pubHelpSmb"),
                  ad_ldap_cdp: t("vault.pubHelpLdap"),
                  sftp_scp: t("vault.pubHelpSftp"),
                  s3_blob: t("vault.pubHelpS3"),
                  webhook_rest: t("vault.pubHelpWebhook"),
                }[pubType]
              }
            </p>

            {pubType === "smb_share" && (
              <div>
                <label className="block text-xs font-medium mb-1">
                  {t("vault.targetFolderUncPath")}
                </label>
                <input
                  value={pubFields.target_dir || ""}
                  onChange={(e) => setPubFields({ target_dir: e.target.value })}
                  required
                  placeholder={t("vault.backupsCrlExportDc01")}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                />
              </div>
            )}

            {pubType === "ad_ldap_cdp" && (
              <div className="space-y-2.5">
                <Field label={t("vault.ldapsHostLabel")}>
                  <input
                    placeholder={t("common.ldapsHostPortE")}
                    value={pubFields.ldaps_host_port || ""}
                    onChange={(e) =>
                      setPubFields({
                        ...pubFields,
                        ldaps_host_port: e.target.value,
                      })
                    }
                    required
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                  />
                </Field>
                <Field label={t("vault.cdpDnLabel")}>
                  <input
                    placeholder={t("vault.cdpObjectDnCn")}
                    value={pubFields.cdp_dn || ""}
                    onChange={(e) =>
                      setPubFields({ ...pubFields, cdp_dn: e.target.value })
                    }
                    required
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                  />
                </Field>
              </div>
            )}

            {pubType === "sftp_scp" && (
              <div className="space-y-2.5">
                <div className="grid grid-cols-3 gap-2">
                  <div className="col-span-2">
                    <Field label={t("vault.sshHostLabel")}>
                      <input
                        placeholder="SSH Host"
                        value={pubFields.host || ""}
                        onChange={(e) =>
                          setPubFields({ ...pubFields, host: e.target.value })
                        }
                        required
                        className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                      />
                    </Field>
                  </div>
                  <Field label={t("vault.sshPortLabel")}>
                    <input
                      placeholder="Port (22)"
                      value={pubFields.port || "22"}
                      onChange={(e) =>
                        setPubFields({ ...pubFields, port: e.target.value })
                      }
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                    />
                  </Field>
                </div>
                <Field label={t("vault.sshUserLabel")}>
                  <input
                    placeholder={t("vault.sshUserEG")}
                    value={pubFields.user || ""}
                    onChange={(e) =>
                      setPubFields({ ...pubFields, user: e.target.value })
                    }
                    required
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  />
                </Field>
                <Field label={t("vault.remotePathLabel")}>
                  <input
                    placeholder={t("vault.targetPathWebServer")}
                    value={pubFields.remote_path || ""}
                    onChange={(e) =>
                      setPubFields({ ...pubFields, remote_path: e.target.value })
                    }
                    required
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                  />
                </Field>
              </div>
            )}

            {pubType === "s3_blob" && (
              <Field label={t("vault.s3EndpointLabel")}>
                <input
                  placeholder="Presigned / Bucket PUT URL (https://s3.../subca.crl)"
                  value={pubFields.endpoint_url || ""}
                  onChange={(e) =>
                    setPubFields({ ...pubFields, endpoint_url: e.target.value })
                  }
                  required
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                />
              </Field>
            )}

            {pubType === "webhook_rest" && (
              <div className="space-y-2.5">
                <Field label={t("vault.webhookUrlLabel")}>
                  <input
                    placeholder={t("vault.targetWebhookUrlHttps")}
                    value={pubFields.url || ""}
                    onChange={(e) =>
                      setPubFields({ ...pubFields, url: e.target.value })
                    }
                    required
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                  />
                </Field>
                <Field label={t("vault.hmacSecretLabel")}>
                  <input
                    type="password"
                    {...secretInputProps}
                    placeholder={t("vault.hmacSha256SignatureSecret")}
                    value={pubFields.hmac_secret || ""}
                    onChange={(e) =>
                      setPubFields({ ...pubFields, hmac_secret: e.target.value })
                    }
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                  />
                </Field>
              </div>
            )}

            {relayAgents.length > 0 && (
              <div>
                <label className="block text-xs font-medium mb-1">
                  {t("vault.relayAgentOptional")}
                </label>
                <select
                  value={relayAgentId}
                  onChange={(e) => setRelayAgentId(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  <option value="">{t("vault.relayAgentDirect")}</option>
                  {relayAgents.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name} ({a.hostname || a.os_arch})
                    </option>
                  ))}
                </select>
              </div>
            )}

            <button
              type="submit"
              disabled={busy || issuingCAs.length === 0}
              className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
            >
              {t("vault.createCrlPublisher")}
            </button>
          </form>
        </div>

        <div className="lg:col-span-7 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <h3 className="text-base font-bold mb-3">
            {t("vault.configuredCrlPublishers", { count: publishers.length })}
          </h3>
          {publishers.length === 0 ? (
            <p className="text-sm text-slate-500">
              {t("vault.thirdPartyCrlPublisher")}
            </p>
          ) : (
            <div className="space-y-3">
              {publishers.map((p) => (
                <div
                  key={p.id}
                  className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4"
                >
                  <div>
                    <div className="font-semibold text-sm">{p.name}</div>
                    <div className="text-xs font-mono text-sky-600 dark:text-sky-400 mt-0.5">
                      {p.publisher_type}
                    </div>
                    <div className="text-xs text-slate-500 mt-1">
                      {t("common.status2")} {p.last_status || "Bereit"}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => handlePublishNow(p.id)}
                      disabled={busy}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer"
                    >
                      <Send className="w-3.5 h-3.5" /> {t("vault.transferNow")}
                    </button>
                    {can("manage_pki") && (
                      <button
                        onClick={() => handleDeletePublisher(p.id)}
                        aria-label={t("vault.deleteCrlPublisher2")}
                        className="p-1.5 rounded-lg hover:bg-rose-500/20 text-rose-500 cursor-pointer"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
