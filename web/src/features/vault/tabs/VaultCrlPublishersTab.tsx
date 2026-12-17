import React, { useState } from "react";
import { Plus, Trash2, Send } from "lucide-react";
import { apiRequest } from "../../../api";
import { useI18n } from "../../../i18n";
import { useConfirm } from "../../../components/ConfirmDialog";
import { useCan } from "../../../lib/permissions";
import { useVaultCtx } from "../VaultContext";
import { secretInputProps } from "../../../lib/noAutofill";
import { Field } from "../../../components/Field";
import { Button } from "../../../components/ui/Button";
import { FormPanel, ListPanel, listRow } from "../../../components/ui/ListPanel";
import { DeployStatus } from "../../../components/DeployStatus";

export function VaultCrlPublishersTab() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const {
    cas,
    agents,
    onFirewallChange,
    pushToast,
    busy,
    setBusy,
    publishers,
    pubCAId,
    setPubCAId,
    loadExtras,
  } = useVaultCtx();
  const [showForm, setShowForm] = useState(false);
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
      setShowForm(false);
      onFirewallChange?.(t("vault.firewallHintPublisher", { name: pubName }));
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
      <ListPanel
        title={t("vault.configuredCrlPublishersTitle")}
        hint={t("vault.automaticallyPushesUpdatedCrls")}
        count={publishers.length}
        action={
          can("manage_pki") && (
            <Button variant="primary" size="sm" onClick={() => setShowForm(true)}>
              <Plus className="w-3.5 h-3.5" aria-hidden="true" /> {t("vault.addNewCrlPublisher")}
            </Button>
          )
        }
        empty={publishers.length === 0 && <p>{t("vault.thirdPartyCrlPublisher")}</p>}
      >
        {publishers.map((p) => (
          <li key={p.id} className={`${listRow} flex flex-wrap items-center justify-between gap-3`}>
            <div className="min-w-0">
              <div className="font-semibold text-sm break-words">{p.name}</div>
              <div className="text-xs font-mono text-ink-muted mt-0.5">{p.publisher_type}</div>
              <DeployStatus status={p.last_status} message={p.last_message} idle={t("vault.publisherReady")} />
            </div>
            <div className="flex items-center gap-1.5">
              <Button size="sm" onClick={() => handlePublishNow(p.id)} disabled={busy}>
                <Send className="w-3.5 h-3.5" aria-hidden="true" /> {t("vault.transferNow")}
              </Button>
              {can("manage_pki") && (
                <button
                  type="button"
                  onClick={() => handleDeletePublisher(p.id)}
                  aria-label={t("vault.deleteCrlPublisher2")}
                  className="p-2 rounded-lg text-ink-faint hover:text-rose-600 dark:hover:text-rose-300 hover:bg-rose-500/10 cursor-pointer"
                >
                  <Trash2 className="w-4 h-4" aria-hidden="true" />
                </button>
              )}
            </div>
          </li>
        ))}
      </ListPanel>
      {showForm && (
        <FormPanel
          title={t("vault.addNewCrlPublisher")}
          submitLabel={t("vault.createCrlPublisher")}
          busy={busy || issuingCAs.length === 0}
          onSubmit={handleCreatePublisher}
          onClose={() => setShowForm(false)}
        >
          <div>
            <label className="block text-xs font-medium mb-1">
              {t("vault.issuingSubCa")}
            </label>
            <select
              value={pubCAId}
              onChange={(e) => setPubCAId(e.target.value)}
              required
              className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm"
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
                className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm"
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
                className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm"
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
          <p className="text-xs text-ink-muted">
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
                className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm font-mono"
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
                  className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm font-mono"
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
                  className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm font-mono"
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
                      className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm font-mono"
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
                    className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm"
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
                  className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm"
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
                  className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm font-mono"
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
                className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm font-mono"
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
                  className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm font-mono"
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
                  className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm font-mono"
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
                className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm"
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

        </FormPanel>
      )}
    </>
  );
}
