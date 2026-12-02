import React, { useEffect, useState } from "react";
import {
  FileKey2,
  Download,
  Upload,
  ShieldAlert,
  Share2,
  Trash2,
  Send,
  CheckCircle2,
  Search,
  X,
} from "lucide-react";
import { SubTabBar } from "./SubTabBar";
import {
  apiRequest,
  asArray,
  type CAItem,
  type CertItem,
  type CRLPublisherItem,
  type EABTokenItem,
} from "./api";
import { Lang, tr } from "./i18n";
import { useConfirm } from "./ConfirmDialog";
import { useCan } from "./permissions";

interface Props {
  tenantId: string;
  lang?: Lang;
  cas: CAItem[];
  certs: CertItem[];
  onChanged: () => void;
  pushToast: (kind: "ok" | "err", text: string) => void;
}

function triggerDownloadFromBase64(filename: string, mime: string, b64: string) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  const blob = new Blob([bytes], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export default function VaultAndCRLView({ tenantId, lang = "de", cas, certs, onChanged, pushToast }: Props) {
  const confirm = useConfirm();
  const can = useCan();
  const [subTab, setSubTab] = useState<"vault" | "crl" | "adcs" | "eab">("vault");
  const [busy, setBusy] = useState(false);
  const [search, setSearch] = useState("");

  // Selected certificate detail & export modal
  const [selectedCert, setSelectedCert] = useState<CertItem | null>(null);
  const [pfxExportPass, setPfxExportPass] = useState("");
  const [revokeReason, setRevokeReason] = useState(1);

  // Import Certificate Modal
  const [showImport, setShowImport] = useState(false);
  const [impMode, setImpMode] = useState<"pfx" | "pem">("pfx");
  const [impName, setImpName] = useState("");
  const [impPfxB64, setImpPfxB64] = useState("");
  const [impPfxPass, setImpPfxPass] = useState("");
  const [impCertPem, setImpCertPem] = useState("");
  const [impChainPem, setImpChainPem] = useState("");
  const [impKeyPem, setImpKeyPem] = useState("");

  // External AD-CS Sub-CA Activation
  const [actCAId, setActCAId] = useState("");
  const [actCertPem, setActCertPem] = useState("");
  const [actChainPem, setActChainPem] = useState("");

  // CRL Publishers & EAB
  const [publishers, setPublishers] = useState<CRLPublisherItem[]>([]);
  const [eabList, setEabList] = useState<EABTokenItem[]>([]);

  const [pubCAId, setPubCAId] = useState("");
  const [pubName, setPubName] = useState("");
  const [pubType, setPubType] = useState("smb_share");
  const [pubFields, setPubFields] = useState<Record<string, string>>({});

  async function loadExtras() {
    if (!tenantId) return;
    try {
      const [pubs, eabs] = await Promise.all([
        apiRequest<CRLPublisherItem[]>("/api/v1/crl-publishers"),
        apiRequest<EABTokenItem[]>("/api/v1/acme/eab"),
      ]);
      setPublishers(asArray(pubs));
      setEabList(asArray(eabs));
      const sub = cas.find((c) => c.ca_type !== "root" && c.status === "active");
      if (sub && !pubCAId) setPubCAId(sub.id);
      const pending = cas.find((c) => c.status === "pending_csr");
      if (pending && !actCAId) setActCAId(pending.id);
    } catch (err) {
      pushToast("err", (err as Error).message);
    }
  }

  useEffect(() => {
    loadExtras();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tenantId, cas.length]);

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

  async function handleExport(format: "pem_cert" | "pem_fullchain" | "pem_bundle" | "pfx") {
    if (!selectedCert) return;
    if (format === "pfx" || format === "pem_bundle") {
      const decision = await confirm({
        title: tr(lang, "Privaten Schlüssel exportieren?", "Export private key?"),
        message: tr(
          lang,
          `Der private Schlüssel von „${selectedCert.common_name}“ verlässt den Tresor. Der Export wird mit Benutzer und Zeitpunkt im Audit-Log protokolliert. Schütze die Datei und lösche sie nach der Verwendung.`,
          `The private key of "${selectedCert.common_name}" leaves the vault. The export is recorded with user and time in the audit log. Protect the file and delete it after use.`
        ),
        confirmLabel: tr(lang, "Exportieren", "Export"),
        danger: false,
      });
      if (!decision.ok) return;
    }
    setBusy(true);
    try {
      const out = await apiRequest<{ filename: string; mime: string; data_b64: string }>(
        `/api/v1/certificates/${selectedCert.id}/export`,
        {
          method: "POST",
          body: { format, pfx_password: pfxExportPass },
        }
      );
      triggerDownloadFromBase64(out.filename, out.mime, out.data_b64);
      pushToast(
        "ok",
        format === "pfx" || format === "pem_bundle"
          ? `Datei ${out.filename} heruntergeladen (im SHA-256 Audit-Log protokolliert).`
          : `Zertifikat ${out.filename} heruntergeladen.`
      );
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeSelected() {
    if (!selectedCert) return;
    const decision = await confirm({
      title: tr(lang, "Zertifikat widerrufen?", "Revoke certificate?"),
      message: tr(
        lang,
        `„${selectedCert.common_name}“ (Grund ${revokeReason}) wird unwiderruflich gesperrt. Die CRL wird sofort neu erzeugt und an alle Publisher gepusht.`,
        `"${selectedCert.common_name}" (reason ${revokeReason}) will be revoked irreversibly. The CRL is regenerated immediately and pushed to all publishers.`
      ),
      confirmLabel: tr(lang, "Widerrufen", "Revoke"),
      requireText: selectedCert.common_name,
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/certificates/${selectedCert.id}/revoke`, {
        method: "POST",
        body: { reason: revokeReason },
      });
      pushToast("ok", "Zertifikat widerrufen & Sperrlisten (CRL/OCSP) aktualisiert.");
      setSelectedCert(null);
      onChanged();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function handlePFXFileSelect(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const res = String(reader.result || "");
      const idx = res.indexOf(",");
      setImpPfxB64(idx >= 0 ? res.slice(idx + 1) : res);
      if (!impName) setImpName(file.name.replace(/\.(pfx|p12)$/i, ""));
    };
    reader.readAsDataURL(file);
  }

  async function handleImportSubmit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await apiRequest("/api/v1/certificates/import", {
        method: "POST",
        body:
          impMode === "pfx"
            ? { name: impName, pfx_base64: impPfxB64, pfx_password: impPfxPass }
            : { name: impName, cert_pem: impCertPem, chain_pem: impChainPem, key_pem: impKeyPem },
      });
      setShowImport(false);
      setImpName("");
      setImpPfxB64("");
      setImpPfxPass("");
      setImpCertPem("");
      setImpChainPem("");
      setImpKeyPem("");
      pushToast("ok", "Zertifikat erfolgreich in den Tresor importiert!");
      onChanged();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleActivateSubCA(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await apiRequest(`/api/v1/pki/cas/${actCAId}/activate`, {
        method: "POST",
        body: { cert_pem: actCertPem, chain_pem: actChainPem },
      });
      setActCertPem("");
      setActChainPem("");
      pushToast("ok", "Externe AD-CS / Root-CA Sub-CA erfolgreich aktiviert!");
      onChanged();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleCreatePublisher(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const cfg: Record<string, unknown> = { ...pubFields };
      if (pubType === "sftp_scp" && pubFields.port) cfg.port = Number(pubFields.port);
      await apiRequest("/api/v1/crl-publishers", {
        method: "POST",
        body: {
          ca_id: pubCAId,
          name: pubName,
          publisher_type: pubType,
          config: cfg,
        },
      });
      setPubName("");
      setPubFields({});
      pushToast("ok", "CRL-Publisher gespeichert.");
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
      const out = await apiRequest<{ message: string }>(`/api/v1/crl-publishers/${id}/publish`, { method: "POST" });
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
      title: tr(lang, "CRL-Publisher löschen?", "Delete CRL publisher?"),
      message: tr(
        lang,
        `„${name}“ wird entfernt. Die Sperrliste wird dann nicht mehr automatisch an dieses Ziel übertragen – Clients, die nur dort abrufen, sehen neue Widerrufe nicht mehr.`,
        `"${name}" will be removed. The CRL will no longer be pushed to this target automatically – clients fetching only from there will miss new revocations.`
      ),
      confirmLabel: tr(lang, "Löschen", "Delete"),
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/crl-publishers/${id}`, { method: "DELETE" });
      pushToast("ok", "CRL-Publisher gelöscht.");
      await loadExtras();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeEAB(id: string) {
    const desc = eabList.find((e) => e.id === id)?.description ?? id;
    const decision = await confirm({
      title: tr(lang, "EAB-Token sperren?", "Revoke EAB token?"),
      message: tr(
        lang,
        `Clients mit dem Token „${desc}“ können danach keine Zertifikate mehr über den internen ACME-Server beziehen.`,
        `Clients using the token "${desc}" can no longer obtain certificates from the internal ACME server.`
      ),
      confirmLabel: tr(lang, "Sperren", "Revoke"),
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/acme/eab/${id}`, { method: "DELETE" });
      pushToast("ok", "EAB-Token widerrufen.");
      await loadExtras();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const pendingCSRCAs = cas.filter((c) => c.status === "pending_csr");
  const issuingCAs = cas.filter((c) => c.ca_type !== "root" && c.status === "active");

  return (
    <div className="space-y-6">
      {/* Header & Sub-Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold tracking-tight flex items-center gap-2.5">
            <FileKey2 className="w-6 h-6 text-sky-500" /> {tr(lang, "Zertifikats-Tresor, Sperrlisten & PKI-Center", "Certificate Vault, CRL & PKI Center")}
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            {tr(
              lang,
              "Zentrale Verwaltung aller öffentlichen, internen und importierten Zertifikate inkl. auditiertem .pfx-Export & CRL-Verteilung.",
              "Central management of all public, internal and imported certificates including audited .pfx export & CRL distribution."
            )}
          </p>
        </div>

        <SubTabBar
          activeId={subTab}
          onChange={setSubTab}
          tabs={[
            {
              id: "vault",
              label: tr(lang, "Tresor & .pfx-Export", "Vault & .pfx Export"),
              count: certs.length,
              icon: <FileKey2 className="w-3.5 h-3.5" />,
            },
            {
              id: "crl",
              label: tr(lang, "CRL-Publisher & AD-CDP", "CRL Publishers & AD CDP"),
              count: publishers.length,
              icon: <Share2 className="w-3.5 h-3.5" />,
            },
            {
              id: "adcs",
              label: tr(lang, "Offline-Root / AD-CS CSR", "Offline Root / AD-CS CSR"),
              count: pendingCSRCAs.length,
              icon: <Upload className="w-3.5 h-3.5" />,
            },
            {
              id: "eab",
              label: tr(lang, "EAB-Tokens", "EAB Tokens"),
              count: eabList.length,
              icon: <ShieldAlert className="w-3.5 h-3.5" />,
            },
          ]}
        />
      </div>

      {/* ==================== 1. ZERTIFIKATS-TRESOR ==================== */}
      {subTab === "vault" && (
        <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="relative flex-1 min-w-[240px] max-w-md">
              <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-2.5" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={tr(lang, "Suche nach FQDN, Name, Seriennummer, Profil...", "Search by FQDN, name, serial number, profile...")}
                className="w-full pl-9 pr-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
            </div>
            <button
              onClick={() => setShowImport(true)}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer"
            >
              <Upload className="w-4 h-4" /> {tr(lang, "Bestehendes Zertifikat (.pfx / PEM) importieren", "Import Existing Certificate (.pfx / PEM)")}
            </button>
          </div>

          {filteredCerts.length === 0 ? (
            <p className="text-sm text-slate-500 py-6 text-center">
              {tr(lang, "Keine passenden Zertifikate im Tresor gefunden.", "No matching certificates found in vault.")}
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-xs text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
                    <th className="py-2.5">{tr(lang, "Bezeichnung", "Name")}</th>
                    <th className="py-2.5">Common Name</th>
                    <th className="py-2.5">{tr(lang, "Quelle / Profil", "Source / Profile")}</th>
                    <th className="py-2.5">{tr(lang, "Gültig bis", "Valid Until")}</th>
                    <th className="py-2.5">Status</th>
                    <th className="py-2.5">{tr(lang, "Details / Export", "Details / Export")}</th>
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
                          <Download className="w-3.5 h-3.5" /> Details &amp; .pfx
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* ==================== 2. CRL-PUBLISHER (ALLE 5 KANÄLE) ==================== */}
      {subTab === "crl" && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-5 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
            <h3 className="text-base font-bold flex items-center gap-2">
              <Share2 className="w-4 h-4 text-sky-500" /> {tr(lang, "Neuen Sperrlisten-Publisher anlegen", "Add New CRL Publisher")}
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              {tr(
                lang,
                "Pusht bei jedem Zertifikatswiderruf automatisch die frische CRL (DER, PEM, JSON, CSV) an Drittsysteme.",
                "Automatically pushes updated CRLs (DER, PEM, JSON, CSV) to external systems on every certificate revocation."
              )}
            </p>
            <form onSubmit={handleCreatePublisher} className="space-y-3">
              <div>
                <label className="block text-xs font-medium mb-1">Issuing Sub-CA *</label>
                <select
                  value={pubCAId}
                  onChange={(e) => setPubCAId(e.target.value)}
                  required
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  <option value="">{tr(lang, "— Aktive Issuing Sub-CA wählen —", "— Select Active Issuing Sub-CA —")}</option>
                  {issuingCAs.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.common_name} ({c.slug})
                    </option>
                  ))}
                </select>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium mb-1">Bezeichnung *</label>
                  <input
                    value={pubName}
                    onChange={(e) => setPubName(e.target.value)}
                    required
                    placeholder="z. B. AD Corp CDP"
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium mb-1">Zielsystem-Typ</label>
                  <select
                    value={pubType}
                    onChange={(e) => {
                      setPubType(e.target.value);
                      setPubFields({});
                    }}
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  >
                    <option value="smb_share">Lokales Verzeichnis / Windows SMB-Share</option>
                    <option value="ad_ldap_cdp">Active Directory LDAP-CDP (Port 636)</option>
                    <option value="sftp_scp">SFTP / SCP (DMZ-Webserver)</option>
                    <option value="s3_blob">S3 / MinIO / Azure Blob Storage</option>
                    <option value="webhook_rest">Signierter REST-Webhook</option>
                  </select>
                </div>
              </div>

              {pubType === "smb_share" && (
                <div>
                  <label className="block text-xs font-medium mb-1">Zielordner / UNC-Pfad *</label>
                  <input
                    value={pubFields.target_dir || ""}
                    onChange={(e) => setPubFields({ target_dir: e.target.value })}
                    required
                    placeholder="/backups/crl-export oder \\dc01.intern\PKI\CRL"
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                  />
                </div>
              )}

              {pubType === "ad_ldap_cdp" && (
                <>
                  <input
                    placeholder="LDAPS Host:Port (z. B. dc01.firma.intern:636)"
                    value={pubFields.ldaps_host_port || ""}
                    onChange={(e) => setPubFields({ ...pubFields, ldaps_host_port: e.target.value })}
                    required
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                  />
                  <input
                    placeholder="CDP Objekt-DN (CN=SubCA,CN=Server,CN=CDP,CN=Public Key Services,...)"
                    value={pubFields.cdp_dn || ""}
                    onChange={(e) => setPubFields({ ...pubFields, cdp_dn: e.target.value })}
                    required
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                  />
                </>
              )}

              {pubType === "sftp_scp" && (
                <div className="space-y-2.5">
                  <div className="grid grid-cols-3 gap-2">
                    <input
                      placeholder="SSH Host"
                      value={pubFields.host || ""}
                      onChange={(e) => setPubFields({ ...pubFields, host: e.target.value })}
                      required
                      className="col-span-2 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                    />
                    <input
                      placeholder="Port (22)"
                      value={pubFields.port || "22"}
                      onChange={(e) => setPubFields({ ...pubFields, port: e.target.value })}
                      className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                    />
                  </div>
                  <input
                    placeholder="SSH Benutzer (z. B. crlpush)"
                    value={pubFields.user || ""}
                    onChange={(e) => setPubFields({ ...pubFields, user: e.target.value })}
                    required
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  />
                  <input
                    placeholder="Zielpfad auf Webserver (z. B. /var/www/html/pki/subca.crl)"
                    value={pubFields.remote_path || ""}
                    onChange={(e) => setPubFields({ ...pubFields, remote_path: e.target.value })}
                    required
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                  />
                </div>
              )}

              {pubType === "s3_blob" && (
                <input
                  placeholder="Presigned / Bucket PUT URL (https://s3.../subca.crl)"
                  value={pubFields.endpoint_url || ""}
                  onChange={(e) => setPubFields({ ...pubFields, endpoint_url: e.target.value })}
                  required
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                />
              )}

              {pubType === "webhook_rest" && (
                <div className="space-y-2.5">
                  <input
                    placeholder="Ziel-Webhook URL (https://...)"
                    value={pubFields.url || ""}
                    onChange={(e) => setPubFields({ ...pubFields, url: e.target.value })}
                    required
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                  />
                  <input
                    type="password"
                    placeholder="HMAC-SHA256 Signatur-Secret (optional)"
                    value={pubFields.hmac_secret || ""}
                    onChange={(e) => setPubFields({ ...pubFields, hmac_secret: e.target.value })}
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                  />
                </div>
              )}

              <button
                type="submit"
                disabled={busy || issuingCAs.length === 0}
                className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
              >
                CRL-Publisher anlegen
              </button>
            </form>
          </div>

          <div className="lg:col-span-7 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <h3 className="text-base font-bold mb-3">Konfigurierte CRL-Publisher ({publishers.length})</h3>
            {publishers.length === 0 ? (
              <p className="text-sm text-slate-500">Noch kein Drittsystem-CRL-Publisher konfiguriert.</p>
            ) : (
              <div className="space-y-3">
                {publishers.map((p) => (
                  <div
                    key={p.id}
                    className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4"
                  >
                    <div>
                      <div className="font-semibold text-sm">{p.name}</div>
                      <div className="text-xs font-mono text-sky-600 dark:text-sky-400 mt-0.5">{p.publisher_type}</div>
                      <div className="text-xs text-slate-500 mt-1">
                        Status: {p.last_status || "Bereit"}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        onClick={() => handlePublishNow(p.id)}
                        disabled={busy}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer"
                      >
                        <Send className="w-3.5 h-3.5" /> Jetzt übertragen
                      </button>
                      {can("manage_pki") && (
                        <button
                          onClick={() => handleDeletePublisher(p.id)}
                          aria-label={tr(lang, "CRL-Publisher löschen", "Delete CRL publisher")}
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
      )}

      {/* ==================== 3. AD-CS / OFFLINE-ROOT SUB-CA AKTIVIERUNG ==================== */}
      {subTab === "adcs" && (
        <div className="max-w-5xl p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-5">
          <div>
            <h3 className="text-lg font-bold">
              {tr(lang, "Externe Sub-CA aktivieren (XCA / OpenSSL / Easy-RSA / AD CS)", "Activate External Sub-CA (XCA / OpenSSL / Easy-RSA / AD CS)")}
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              {tr(lang, "So signierst du den in AutoCert erzeugten Sub-CA-CSR mit deiner bestehenden Root-CA:", "How to sign the AutoCert Sub-CA CSR with your existing Root CA:")}
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
            <div className="p-4 rounded-xl bg-sky-50/70 dark:bg-sky-950/30 border border-sky-200 dark:border-sky-800 space-y-2">
              <div className="font-bold text-sky-800 dark:text-sky-200">1. XCA (Desktop GUI)</div>
              <ol className="list-decimal list-inside space-y-1 text-slate-700 dark:text-slate-300">
                <li>{tr(lang, "CSR unter „Certificate Signing Requests“ importieren", "Import CSR under Certificate Signing Requests")}</li>
                <li>{tr(lang, "Rechtsklick → Sign → Vorlage „[default] CA“ wählen", "Right-click → Sign → Template “[default] CA”")}</li>
                <li>{tr(lang, "Als PEM (.crt) exportieren", "Export certificate as PEM (.crt)")}</li>
              </ol>
            </div>
            <div className="p-4 rounded-xl bg-emerald-50/70 dark:bg-emerald-950/20 border border-emerald-200 dark:border-emerald-800 space-y-2">
              <div className="font-bold text-emerald-800 dark:text-emerald-200">2. OpenSSL / Easy-RSA</div>
              <p className="text-slate-600 dark:text-slate-300">
                {tr(lang, "CSR als CA-Zertifikat signieren:", "Sign CSR as CA certificate:")}
              </p>
              <code className="block p-2 rounded-lg bg-slate-950 text-emerald-300 font-mono text-[11px] break-all">
                easyrsa sign-req ca autocert-subca
              </code>
            </div>
            <div className="p-4 rounded-xl bg-amber-50/70 dark:bg-amber-950/20 border border-amber-200 dark:border-amber-800 space-y-2">
              <div className="font-bold text-amber-900 dark:text-amber-200">3. Microsoft AD CS</div>
              <p className="text-slate-600 dark:text-slate-300">
                {tr(lang, "Per certreq einreichen:", "Submit via certreq:")}
              </p>
              <code className="block p-2 rounded-lg bg-slate-950 text-amber-200 font-mono text-[11px] break-all">
                certreq -submit -attrib &quot;CertificateTemplate:SubCA&quot; subca.csr subca.cer
              </code>
            </div>
          </div>

          {pendingCSRCAs.length === 0 ? (
            <p className="text-sm text-slate-600 dark:text-slate-400">
              {tr(
                lang,
                "Aktuell wartet keine Sub-CA im Status pending_csr auf Aktivierung. Du kannst unter Interne CA → Root- & Sub-CA einrichten jederzeit einen neuen Sub-CA-CSR erzeugen.",
                "No Sub-CA is currently awaiting activation (pending_csr). You can generate a new Sub-CA CSR anytime under Internal CA → Root & Sub-CA Setup."
              )}
            </p>
          ) : (
            <form onSubmit={handleActivateSubCA} className="space-y-4">
              <select
                value={actCAId}
                onChange={(e) => setActCAId(e.target.value)}
                required
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              >
                {pendingCSRCAs.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.common_name} ({c.slug})
                  </option>
                ))}
              </select>
              <div>
                <label className="block text-xs font-medium mb-1">
                  Ausgestelltes Sub-CA-Zertifikat (PEM <code>-----BEGIN CERTIFICATE-----</code>) *
                </label>
                <textarea
                  rows={5}
                  value={actCertPem}
                  onChange={(e) => setActCertPem(e.target.value)}
                  required
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs font-mono"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">Zertifikatskette inkl. Root-CA (PEM)</label>
                <textarea
                  rows={4}
                  value={actChainPem}
                  onChange={(e) => setActChainPem(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs font-mono"
                />
              </div>
              <button
                type="submit"
                disabled={busy}
                className="px-5 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold cursor-pointer"
              >
                Sub-CA jetzt aktivieren
              </button>
            </form>
          )}
        </div>
      )}

      {/* ==================== 4. EAB TOKENS LIST ==================== */}
      {subTab === "eab" && (
        <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <h3 className="text-base font-bold mb-3">Ausgestellte Interne ACME EAB-Tokens ({eabList.length})</h3>
          {eabList.length === 0 ? (
            <p className="text-sm text-slate-500">Noch keine EAB-Tokens erstellt.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-xs text-slate-500 border-b border-slate-200 dark:border-slate-800">
                    <th className="py-2">Beschreibung</th>
                    <th className="py-2">KID</th>
                    <th className="py-2">Erlaubte FQDNs</th>
                    <th className="py-2">Status</th>
                    <th className="py-2">Aktion</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {eabList.map((e) => (
                    <tr key={e.id}>
                      <td className="py-3 font-medium">{e.description}</td>
                      <td className="py-3 font-mono text-xs text-sky-600 dark:text-sky-400">{e.kid}</td>
                      <td className="py-3 font-mono text-xs">{asArray(e.allowed_domains).join(", ")}</td>
                      <td className="py-3">
                        <span
                          className={`px-2 py-0.5 text-xs font-semibold rounded-full ${
                            e.revoked
                              ? "bg-rose-100 text-rose-800 dark:bg-rose-500/20 dark:text-rose-300"
                              : "bg-emerald-100 text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300"
                          }`}
                        >
                          {e.revoked ? "Widerrufen" : "Aktiv"}
                        </span>
                      </td>
                      <td className="py-3">
                        {!e.revoked && can("manage_pki") && (
                          <button
                            onClick={() => handleRevokeEAB(e.id)}
                            className="px-2.5 py-1 rounded-lg bg-rose-500/15 hover:bg-rose-500/30 text-rose-600 dark:text-rose-300 text-xs font-semibold cursor-pointer"
                          >
                            Sperren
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
      )}

      {/* ==================== MODAL: CERT DETAILS & .PFX EXPORT ==================== */}
      {selectedCert && (
        <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-2xl p-6 space-y-5 max-h-[90vh] overflow-y-auto">
            <div className="flex items-start justify-between">
              <div>
                <h3 className="text-lg font-bold">{selectedCert.name}</h3>
                <p className="text-xs font-mono text-sky-600 dark:text-sky-400">{selectedCert.common_name}</p>
              </div>
              <button onClick={() => setSelectedCert(null)} className="p-1.5 rounded-lg hover:bg-slate-800 cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs bg-slate-50 dark:bg-slate-950 p-4 rounded-xl border border-slate-200 dark:border-slate-800">
              <div>
                <span className="text-slate-500 block">Seriennummer</span>
                <code className="break-all">{selectedCert.serial_number}</code>
              </div>
              <div>
                <span className="text-slate-500 block">SHA-256 Thumbprint</span>
                <code className="break-all">{selectedCert.thumbprint_sha256}</code>
              </div>
              <div>
                <span className="text-slate-500 block">SAN DNS-Einträge</span>
                <code>{asArray(selectedCert.san_dns).join(", ") || selectedCert.common_name}</code>
              </div>
              <div>
                <span className="text-slate-500 block">Private Key im Tresor?</span>
                <strong className="text-emerald-600 dark:text-emerald-400">
                  {selectedCert.has_private_key ? "Ja (geschützt verfügbar)" : "Nein (externer CSR)"}
                </strong>
              </div>
            </div>

            {/* Public PEM Downloads */}
            <div className="flex flex-wrap gap-2.5">
              <button
                onClick={() => handleExport("pem_cert")}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 text-xs font-semibold cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" /> Zertifikat (.crt PEM)
              </button>
              <button
                onClick={() => handleExport("pem_fullchain")}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 text-xs font-semibold cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" /> FullChain (.pem)
              </button>
            </div>

            {/* Audited Private Key / PKCS#12 (.pfx) Export */}
            {selectedCert.has_private_key && can("export_key") && (
              <div className="p-4 rounded-xl bg-amber-50 dark:bg-slate-800/90 border border-amber-400/70 dark:border-amber-500/50 space-y-3">
                <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                  <ShieldAlert className="w-4 h-4 text-amber-600 dark:text-amber-400" />
                  Auditierter PKCS#12 (.pfx) &amp; Private-Key-Export (wird im SHA-256 Audit-Log festgehalten)
                </div>
                <div className="flex flex-wrap gap-2.5">
                  <input
                    type="password"
                    minLength={6}
                    value={pfxExportPass}
                    onChange={(e) => setPfxExportPass(e.target.value)}
                    placeholder="PFX-Schutzpasswort (min. 6 Zeichen)"
                    className="flex-1 min-w-[200px] px-3 py-2 rounded-xl bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
                  />
                  <button
                    onClick={() => handleExport("pfx")}
                    disabled={busy || pfxExportPass.length < 6}
                    className="px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer"
                  >
                    Als .pfx herunterladen
                  </button>
                  <button
                    onClick={() => handleExport("pem_bundle")}
                    disabled={busy}
                    className="px-3.5 py-2 rounded-xl bg-slate-200 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs font-semibold cursor-pointer"
                  >
                    PEM + Key Bundle
                  </button>
                </div>
              </div>
            )}

            {/* Revocation */}
            {selectedCert.status !== "revoked" && can("revoke_cert") && (
              <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                <select
                  value={revokeReason}
                  onChange={(e) => setRevokeReason(Number(e.target.value))}
                  className="px-3 py-1.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs"
                >
                  <option value={0}>Grund: Unspecified (0)</option>
                  <option value={1}>Grund: Key Compromise (1)</option>
                  <option value={4}>Grund: Superseded / Ersetzt (4)</option>
                  <option value={5}>Grund: Cessation of Operation (5)</option>
                </select>
                <button
                  onClick={handleRevokeSelected}
                  disabled={busy}
                  className="px-4 py-1.5 rounded-xl bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold cursor-pointer"
                >
                  Zertifikat jetzt widerrufen
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      {/* ==================== MODAL: IMPORT CERTIFICATE ==================== */}
      {showImport && (
        <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-2xl p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-lg font-bold flex items-center gap-2">
                <CheckCircle2 className="w-5 h-5 text-sky-500" /> Bestehendes Zertifikat importieren
              </h3>
              <button onClick={() => setShowImport(false)} className="p-1.5 rounded-lg hover:bg-slate-800 cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="inline-flex p-1 rounded-xl bg-slate-200 dark:bg-slate-950">
              <button
                type="button"
                onClick={() => setImpMode("pfx")}
                className={`px-3 py-1 rounded-lg text-xs font-semibold cursor-pointer ${
                  impMode === "pfx" ? "bg-sky-600 text-white" : ""
                }`}
              >
                PKCS#12 (.pfx / .p12) Datei
              </button>
              <button
                type="button"
                onClick={() => setImpMode("pem")}
                className={`px-3 py-1 rounded-lg text-xs font-semibold cursor-pointer ${
                  impMode === "pem" ? "bg-sky-600 text-white" : ""
                }`}
              >
                PEM-Text (Cert + Key)
              </button>
            </div>

            <form onSubmit={handleImportSubmit} className="space-y-3">
              <input
                value={impName}
                onChange={(e) => setImpName(e.target.value)}
                required
                placeholder="Bezeichnung im Tresor (z. B. gekauftes EV-Zertifikat)"
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />

              {impMode === "pfx" ? (
                <>
                  <input
                    type="file"
                    accept=".pfx,.p12"
                    onChange={handlePFXFileSelect}
                    required
                    className="w-full text-xs file:mr-3 file:px-3 file:py-1.5 file:rounded-lg file:border-0 file:bg-sky-600 file:text-white file:font-semibold"
                  />
                  <input
                    type="password"
                    value={impPfxPass}
                    onChange={(e) => setImpPfxPass(e.target.value)}
                    placeholder="PFX-Passwort zum Entschlüsseln"
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  />
                </>
              ) : (
                <>
                  <textarea
                    rows={3}
                    value={impCertPem}
                    onChange={(e) => setImpCertPem(e.target.value)}
                    required
                    placeholder="-----BEGIN CERTIFICATE----- ..."
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs font-mono"
                  />
                  <textarea
                    rows={2}
                    value={impChainPem}
                    onChange={(e) => setImpChainPem(e.target.value)}
                    placeholder="Intermediate Chain PEM (optional)"
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs font-mono"
                  />
                  <textarea
                    rows={3}
                    value={impKeyPem}
                    onChange={(e) => setImpKeyPem(e.target.value)}
                    placeholder="-----BEGIN PRIVATE KEY----- (optional)"
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs font-mono"
                  />
                </>
              )}

              <button
                type="submit"
                disabled={busy}
                className="w-full py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold cursor-pointer"
              >
                Zertifikat jetzt importieren
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
