import React, { useEffect, useState, useCallback } from "react";
import QRCode from "qrcode";
import { useI18n } from "./i18n";
import {
  Shield,
  LayoutDashboard,
  Building2,
  Award,
  ServerCog,
  Activity,
  UserCheck,
  Database,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Lock,
  Unlock,
  Plus,
  RefreshCw,
  LogOut,
  Sun,
  Moon,
  Copy,
  Search,
  KeyRound,
  Sparkles,
  Globe,
  FileKey2,
  HelpCircle,
  Network,
  Laptop,
  Users,
  Clock,
  Compass,
} from "lucide-react";
import PublicAcmeView from "./features/public-acme/PublicAcmeView";
import VaultAndCrlView from "./features/vault/VaultAndCrlView";
import { TargetsAndAgentsView } from "./features/targets/TargetsAndAgentsView";
import { MonitoringAndSsoView } from "./features/monitoring/MonitoringAndSsoView";
import { FirewallMatrixView } from "./features/firewall/FirewallMatrixView";
import { AdEnrollmentView } from "./features/ad-enrollment/AdEnrollmentView";
import { UsersAndRbacView } from "./features/users/UsersAndRbacView";
import { HelpAndChangelogModal } from "./features/help/HelpAndChangelogModal";
import { QuickstartModal } from "./features/quickstart/QuickstartModal";
import { SubTabBar } from "./components/SubTabBar";
import { useConfirm } from "./components/ConfirmDialog";
import { setSessionRoles, useCan } from "./lib/permissions";
import { revokeReasonOptions } from "./features/pki/revocationReasons";
import {
  apiRequest,
  asArray,
  previewSlug,
  setOnUnauthorized,
  type Tenant,
  type UserMe,
  type SystemInfo,
  type SystemSettingsItem,
  type SchedulerStatusItem,
  type CAItem,
  type CertItem,
  type TargetItem,
  type AuditEntry,
  type MonitoringSummary,
  adoptSessionToken,
} from "./api";

type TabKey = "dashboard" | "tenants" | "users" | "public_acme" | "pki" | "ad_enroll" | "vault" | "targets" | "monitoring" | "firewall" | "account" | "system";

interface ToastMsg {
  id: number;
  kind: "ok" | "err";
  text: string;
}

export default function App() {
  const { t, lang, setLang } = useI18n();
  const [token, setToken] = useState<string>(() => sessionStorage.getItem("autocert_token") || "");
  const [me, setMe] = useState<UserMe | null>(null);
  const [sys, setSys] = useState<SystemInfo | null>(null);
  const [dark, setDark] = useState<boolean>(() => {
    const saved = localStorage.getItem("autocert_theme");
    return saved ? saved === "dark" : true;
  });
  const confirm = useConfirm();
  const can = useCan();

  // Rollen für die Darstellung (Buttons ausblenden) an alle Views weitergeben; durchgesetzt wird im Backend.
  useEffect(() => {
    setSessionRoles(me);
  }, [me]);
  const [activeTab, setActiveTab] = useState<TabKey>("dashboard");
  const [pkiSubTab, setPkiSubTab] = useState<"overview" | "setup" | "eab">("overview");
  const [sysSubTab, setSysSubTab] = useState<"endpoints" | "security" | "audit">("endpoints");
  const [helpOpen, setHelpOpen] = useState<boolean>(false);
  const [quickstartOpen, setQuickstartOpen] = useState<boolean>(false);
  const [fwHint, setFwHint] = useState<string | null>(
    () => localStorage.getItem("autocert_fw_ack_reason")
  );
  const notifyFirewallChange = useCallback((reason: string) => {
    localStorage.setItem("autocert_fw_ack_reason", reason);
    setFwHint(reason);
  }, []);
  const acknowledgeFirewallHint = useCallback(() => {
    localStorage.removeItem("autocert_fw_ack_reason");
    setFwHint(null);
  }, []);
  const [busy, setBusy] = useState<boolean>(false);
  const [toasts, setToasts] = useState<ToastMsg[]>([]);

  // Login state
  const [loginUser, setLoginUser] = useState("admin");
  const [loginPass, setLoginPass] = useState("");
  const [loginTotp, setLoginTotp] = useState("");
  const [loginError, setLoginError] = useState("");

  // Domain Data
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [selectedTenantId, setSelectedTenantId] = useState<string>(
    () => sessionStorage.getItem("autocert_tenant") || ""
  );
  const [summary, setSummary] = useState<MonitoringSummary | null>(null);
  const [cas, setCas] = useState<CAItem[]>([]);
  const [certs, setCerts] = useState<CertItem[]>([]);
  const [targets, setTargets] = useState<TargetItem[]>([]);
  const [audits, setAudits] = useState<AuditEntry[]>([]);

  // Forms: Tenant
  const [tName, setTName] = useState("");
  const [tSlug, setTSlug] = useState("");
  const [tSlugTouched, setTSlugTouched] = useState(false);
  const [tEmail, setTEmail] = useState("");

  // Forms: PKI & Certs
  const [rcaSlug, setRcaSlug] = useState("");
  const [rcaCN, setRcaCN] = useState("");
  const [rcaOrg, setRcaOrg] = useState("");
  const [rcaOrgUnit, setRcaOrgUnit] = useState("");
  const [rcaCountry, setRcaCountry] = useState("");
  const [rcaLocality, setRcaLocality] = useState("");
  const [rcaYears, setRcaYears] = useState(15);
  const [rcaAlg, setRcaAlg] = useState("ECDSA-P384");
  const [rcaPass, setRcaPass] = useState("");
  const [rootBackupCard, setRootBackupCard] = useState<{
    id: string;
    slug: string;
    commonName: string;
    org: string;
    keyAlg: string;
    passphrase: string;
    certPem: string;
  } | null>(null);
  const [showRootPass, setShowRootPass] = useState(false);

  const [scaParent, setScaParent] = useState("");
  const [scaPass, setScaPass] = useState("");
  const [scaSlug, setScaSlug] = useState("");
  const [scaCN, setScaCN] = useState("");
  const [scaOrg, setScaOrg] = useState("");
  const [scaOrgUnit, setScaOrgUnit] = useState("");
  const [scaCountry, setScaCountry] = useState("");
  const [scaAlg, setScaAlg] = useState("ECDSA-P256");
  const [scaYears, setScaYears] = useState(5);
  const [scaDomains, setScaDomains] = useState("");
  const [scaCustomCRLs, setScaCustomCRLs] = useState("");
  const [generatedCSR, setGeneratedCSR] = useState("");

  const [certName, setCertName] = useState("");
  const [certSubCA, setCertSubCA] = useState("");
  const [certProfile, setCertProfile] = useState("tls_server");
  const [certKeyAlg, setCertKeyAlg] = useState("ECDSA-P256");
  const [certCN, setCertCN] = useState("");
  const [certSANs, setCertSANs] = useState("");
  const [certSANIPs, setCertSANIPs] = useState("");
  const [certSANEmails, setCertSANEmails] = useState("");
  const [certSubjOrg, setCertSubjOrg] = useState("");
  const [certSubjOU, setCertSubjOU] = useState("");
  const [certSubjCountry, setCertSubjCountry] = useState("");
  const [certOwner, setCertOwner] = useState("");
  const [certNotes, setCertNotes] = useState("");
  const [certDays, setCertDays] = useState(90);

  const [eabSubCA, setEabSubCA] = useState("");
  const [eabDesc, setEabDesc] = useState("");
  const [eabDomains, setEabDomains] = useState("");
  const [eabSnippet, setEabSnippet] = useState("");

  // Forms: Live Probe
  const [probeHost, setProbeHost] = useState("github.com");
  const [probePort, setProbePort] = useState(443);
  const [probeProto, setProbeProto] = useState("https");
  const [probeOut, setProbeOut] = useState<Record<string, unknown> | null>(null);

  // Forms: Account & MFA
  const [oldPassword, setOldPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [mfaSecret, setMfaSecret] = useState("");
  const [mfaQRDataUrl, setMfaQRDataUrl] = useState("");
  const [mfaCode, setMfaCode] = useState("");

  // Audit Verification & System Settings
  const [auditResult, setAuditResult] = useState<{ valid: boolean; verified_entries: number } | null>(null);
  const [sysSettings, setSysSettings] = useState<SystemSettingsItem | null>(null);
  const [initialCRLBaseURL, setInitialCRLBaseURL] = useState("");
  const [schedStatus, setSchedStatus] = useState<SchedulerStatusItem | null>(null);
  const [restartPending, setRestartPending] = useState<boolean>(false);

  const pushToast = useCallback((kind: "ok" | "err", text: string) => {
    const id = Date.now() + Math.random();
    setToasts((prev) => [...prev, { id, kind, text }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((x) => x.id !== id));
    }, 5500);
  }, []);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem("autocert_theme", dark ? "dark" : "light");
  }, [dark]);

  useEffect(() => {
    setOnUnauthorized(() => {
      sessionStorage.removeItem("autocert_token");
      setToken("");
      setMe(null);
      setLoginError(t("app.sessionHasExpiredPlease"));
    });
  }, [t]);

  const loadTenantScopedData = useCallback(
    async (tid: string, tok: string) => {
      if (!tid || !tok) return;
      try {
        const [sum, caList, certList, tgList, auList] = await Promise.all([
          apiRequest<MonitoringSummary>("/api/v1/monitoring/summary", { token: tok, tenantId: tid }),
          apiRequest<CAItem[]>("/api/v1/pki/cas", { token: tok, tenantId: tid }),
          apiRequest<CertItem[]>("/api/v1/certificates", { token: tok, tenantId: tid }),
          apiRequest<TargetItem[]>("/api/v1/targets", { token: tok, tenantId: tid }),
          apiRequest<AuditEntry[]>("/api/v1/audit", { token: tok, tenantId: tid }),
        ]);
        setSummary(sum);
        const safeCAs = asArray(caList);
        setCas(safeCAs);
        const safeCerts = asArray(certList);
        const safeTargets = asArray(tgList);
        setCerts(safeCerts);
        setTargets(safeTargets);
        setAudits(asArray(auList));

        if (!localStorage.getItem("autocert_quickstart_done") && safeCAs.length === 0 && safeCerts.length === 0 && safeTargets.length === 0) {
          setQuickstartOpen(true);
        }

        const activeSub = safeCAs.find((c) => c.ca_type !== "root" && c.status === "active");
        if (activeSub) {
          setCertSubCA((prev) => prev || activeSub.id);
          setEabSubCA((prev) => prev || activeSub.id);
        }
      } catch (err) {
        pushToast("err", (err as Error).message);
      }
    },
    [pushToast]
  );

  const bootstrapSession = useCallback(
    async (tok: string) => {
      if (!tok) return;
      try {
        const [meResp, sysResp, tenantList, settingsResp, schedResp] = await Promise.all([
          apiRequest<UserMe>("/api/v1/auth/me", { token: tok }),
          apiRequest<SystemInfo>("/api/v1/system/info", { token: tok }),
          apiRequest<Tenant[]>("/api/v1/tenants", { token: tok }),
          apiRequest<SystemSettingsItem>("/api/v1/system/settings", { token: tok }).catch(() => null),
          apiRequest<SchedulerStatusItem>("/api/v1/system/scheduler/status", { token: tok }).catch(() => null),
        ]);
        setMe(meResp);
        setSys(sysResp);
        if (settingsResp) {
          setSysSettings(settingsResp);
          setInitialCRLBaseURL(settingsResp.public_crl_base_url || "");
        }
        if (schedResp) setSchedStatus(schedResp);
        const safeTenants = asArray(tenantList);
        setTenants(safeTenants);

        let tid = sessionStorage.getItem("autocert_tenant") || "";
        if (!tid || !safeTenants.some((x) => x.id === tid)) {
          tid = safeTenants[0]?.id || "";
        }
        setSelectedTenantId(tid);
        if (tid) {
          sessionStorage.setItem("autocert_tenant", tid);
          await loadTenantScopedData(tid, tok);
        }
      } catch (err) {
        sessionStorage.removeItem("autocert_token");
        setToken("");
        setLoginError((err as Error).message);
      }
    },
    [loadTenantScopedData]
  );

  useEffect(() => {
    if (token) {
      bootstrapSession(token);
    }
  }, [token, bootstrapSession]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setLoginError("");
    setBusy(true);
    try {
      const res = await apiRequest<{ token: string }>("/api/v1/auth/login", {
        method: "POST",
        body: { username: loginUser, password: loginPass, totp_code: loginTotp },
      });
      sessionStorage.setItem("autocert_token", res.token);
      setLoginPass("");
      setLoginTotp("");
      setToken(res.token);
      pushToast("ok", t("login.successfullySignedAutocert"));
    } catch (err) {
      setLoginError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function handleLogout() {
    // Token serverseitig sperren (Fire-and-forget), danach lokal aufräumen.
    const tok = sessionStorage.getItem("autocert_token");
    if (tok) {
      void fetch("/api/v1/auth/logout", { method: "POST", headers: { Authorization: `Bearer ${tok}` } }).catch(() => undefined);
    }
    sessionStorage.clear();
    setToken("");
    setMe(null);
  }

  async function handleSelectTenant(newTid: string) {
    setSelectedTenantId(newTid);
    sessionStorage.setItem("autocert_tenant", newTid);
    await loadTenantScopedData(newTid, token);
    pushToast("ok", t("app.tenantContextSwitched"));
  }

  async function handleCreateTenant(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const effectiveSlug = tSlugTouched && tSlug ? tSlug : previewSlug(tName);
      const created = await apiRequest<Tenant>("/api/v1/tenants", {
        method: "POST",
        body: { slug: effectiveSlug, name: tName, contact_email: tEmail },
      });
      setTName("");
      setTSlug("");
      setTSlugTouched(false);
      setTEmail("");
      pushToast("ok", t("tenants.tenantCreatedSuccessfully", { name: created.name, slug: created.slug }));
      const updated = asArray(await apiRequest<Tenant[]>("/api/v1/tenants"));
      setTenants(updated);
      setSelectedTenantId(created.id);
      sessionStorage.setItem("autocert_tenant", created.id);
      await loadTenantScopedData(created.id, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function downloadPEMFile(filename: string, content: string) {
    const blob = new Blob([content], { type: "application/x-x509-ca-cert" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleCreateRootCA(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const created = await apiRequest<CAItem>("/api/v1/pki/root-ca", {
        method: "POST",
        body: {
          slug: previewSlug(rcaSlug || rcaCN),
          common_name: rcaCN,
          organization: rcaOrg,
          org_unit: rcaOrgUnit.trim(),
          country: rcaCountry.trim(),
          locality: rcaLocality.trim(),
          key_algorithm: rcaAlg,
          root_passphrase: rcaPass,
          validity_years: Number(rcaYears) || 15,
        },
      });
      setRootBackupCard({
        id: created.id,
        slug: created.slug,
        commonName: created.common_name || rcaCN,
        org: rcaOrg,
        keyAlg: rcaAlg,
        passphrase: rcaPass,
        certPem: created.cert_pem || "",
      });
      setShowRootPass(false);
      setRcaSlug("");
      setRcaCN("");
      setRcaPass("");
      pushToast("ok", t("pki.rootCaCreatedSealed"));
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateSubCA(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const splitCSV = (raw: string) =>
        raw
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
      const out = await apiRequest<CAItem>("/api/v1/pki/sub-ca", {
        method: "POST",
        body: {
          root_ca_id: scaParent,
          root_passphrase: scaPass,
          slug: previewSlug(scaSlug || scaCN),
          common_name: scaCN,
          organization: scaOrg.trim() || "AutoCert PKI",
          org_unit: scaOrgUnit.trim(),
          country: scaCountry.trim(),
          key_algorithm: scaAlg,
          validity_years: Number(scaYears) || 5,
          permitted_domains: splitCSV(scaDomains),
          custom_crl_urls: splitCSV(scaCustomCRLs),
        },
      });
      setScaPass("");
      setScaSlug("");
      setScaCN("");
      if (out.csr_pem) {
        setGeneratedCSR(out.csr_pem);
        pushToast("ok", t("pki.externalSubCaCsr"));
      } else {
        pushToast("ok", t("pki.issuingSubCaActivated", { common_name: out.common_name }));
      }
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleIssueInternalCert(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const splitCSV = (raw: string) =>
        raw
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
      await apiRequest("/api/v1/certificates/internal", {
        method: "POST",
        body: {
          name: certName,
          sub_ca_id: certSubCA,
          profile: certProfile,
          common_name: certCN,
          san_dns: splitCSV(certSANs),
          san_ips: splitCSV(certSANIPs),
          san_emails: splitCSV(certSANEmails),
          key_algorithm: certKeyAlg,
          subject_org: certSubjOrg.trim(),
          subject_ou: certSubjOU.trim(),
          subject_country: certSubjCountry.trim(),
          owner: certOwner.trim(),
          notes: certNotes.trim(),
          validity_days: Number(certDays) || 90,
        },
      });
      setCertName("");
      setCertCN("");
      setCertSANs("");
      setCertSANIPs("");
      setCertSANEmails("");
      setCertSubjOrg("");
      setCertSubjOU("");
      setCertSubjCountry("");
      setCertOwner("");
      setCertNotes("");
      pushToast("ok", t("pki.certificateSignedStoredSuccessfully"));
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeCert(certId: string) {
    const target = certs.find((c) => c.id === certId);
    const cn = target?.common_name ?? certId;
    const decision = await confirm({
      title: t("common.revokeCertificate"),
      message: t("pki.revokedIrreversiblyCrlRegenerated", { cn }),
      confirmLabel: t("common.revoke"),
      requireText: cn,
      select: { label: t("pki.revocationReason"), options: revokeReasonOptions(t), defaultValue: "0" },
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/certificates/${certId}/revoke`, {
        method: "POST",
        body: { reason: Number(decision.value ?? 0) },
      });
      pushToast("ok", t("pki.certificateRevokedCrlOcsp"));
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateEAB(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const out = await apiRequest<{
        kid: string;
        hmac_key: string;
        directory_url: string;
        allowed_domains: string[];
      }>("/api/v1/acme/eab", {
        method: "POST",
        body: {
          sub_ca_id: eabSubCA,
          description: eabDesc,
          allowed_domains: eabDomains
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
          allowed_cidrs: [],
          allow_preauthorized: true,
        },
      });
      setEabSnippet(
        `# ACME Directory URL (Port 8444):\n${out.directory_url}\n\n` +
          `# EAB Key ID:   ${out.kid}\n# EAB HMAC Key: ${out.hmac_key}\n\n` +
          `# Synology / Linux (certbot):\ncertbot certonly --standalone --server "${out.directory_url}" \\\n  --eab-kid "${out.kid}" --eab-hmac-key "${out.hmac_key}" -d ${out.allowed_domains[0]}\n\n` +
          `# Windows (win-acme):\nwacs.exe --baseuri "${out.directory_url}" --eab-key-identifier "${out.kid}" --eab-key "${out.hmac_key}" --target manual --host ${out.allowed_domains[0]}`
      );
      pushToast("ok", t("pki.acmeEabProvisionerToken"));
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRunProbe(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const out = await apiRequest<Record<string, unknown>>("/api/v1/monitoring/probe", {
        method: "POST",
        body: { host: probeHost, port: Number(probePort), protocol: probeProto },
      });
      setProbeOut(out);
      pushToast("ok", t("common.liveTlsCheckCompleted", { probeHost, probePort }));
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleChangePassword(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const out = await apiRequest<{ token?: string }>("/api/v1/auth/change-password", {
        method: "POST",
        body: { current_password: oldPassword, new_password: newPassword },
      });
      adoptSessionToken(out.token);
      setOldPassword("");
      setNewPassword("");
      pushToast("ok", t("account.passwordUpdatedSuccessfullyArgon2id"));
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleStartMFASetup() {
    setBusy(true);
    try {
      const out = await apiRequest<{ secret: string; otpauth_uri: string }>("/api/v1/auth/mfa/setup", {
        method: "POST",
      });
      setMfaSecret(out.secret);
      const dataUrl = await QRCode.toDataURL(out.otpauth_uri, { width: 220, margin: 1 });
      setMfaQRDataUrl(dataUrl);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleConfirmMFA(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const out = await apiRequest<{ token?: string }>("/api/v1/auth/mfa/enable", {
        method: "POST",
        body: { secret: mfaSecret, code: mfaCode },
      });
      adoptSessionToken(out.token);
      setMfaSecret("");
      setMfaQRDataUrl("");
      setMfaCode("");
      pushToast("ok", t("account.totpTwoFactorAuthentication"));
      await bootstrapSession(token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleEncryption(nextEnabled: boolean) {
    if (!nextEnabled) {
      const decision = await confirm({
        title: t("system.disableFieldEncryption"),
        message: t("system.privateKeysTenantKeys"),
        confirmLabel: t("system.switchPlaintext"),
        requireText: "KLARTEXT",
      });
      if (!decision.ok) return;
    }
    setBusy(true);
    try {
      const out = await apiRequest<{ db_encryption_enabled: boolean; migrated_secrets: number }>(
        "/api/v1/system/encryption",
        { method: "POST", body: { enabled: nextEnabled } }
      );
      setSys((prev) => (prev ? { ...prev, db_encryption_enabled: out.db_encryption_enabled } : prev));
      const updatedTenants = asArray(await apiRequest<Tenant[]>("/api/v1/tenants"));
      setTenants(updatedTenants);
      pushToast(
        "ok",
        out.db_encryption_enabled
          ? t("system.encryptionEnabledToast", { count: out.migrated_secrets })
          : t("system.encryptionDisabledToast", { count: out.migrated_secrets })
      );
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveSystemSettings(e: React.FormEvent) {
    e.preventDefault();
    if (!sysSettings) return;
    setBusy(true);
    try {
      const out = await apiRequest<{ settings: SystemSettingsItem; restart_required: boolean }>(
        "/api/v1/system/settings",
        {
          method: "PUT",
          body: sysSettings,
        }
      );
      setSysSettings(out.settings);
      setInitialCRLBaseURL(out.settings.public_crl_base_url || "");
      setRestartPending(out.restart_required);
      const sysResp = await apiRequest<SystemInfo>("/api/v1/system/info");
      setSys(sysResp);
      notifyFirewallChange(t("system.modulesListenerPorts"));
      pushToast(
        "ok",
        out.restart_required
          ? t("system.settingsSavedNoteChanged")
          : t("system.systemSettingsModulesSaved")
      );
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRunSchedulerNow() {
    setBusy(true);
    try {
      const out = await apiRequest<SchedulerStatusItem>("/api/v1/system/scheduler/run", { method: "POST" });
      setSchedStatus(out);
      pushToast(
        "ok",
        t("system.schedulerRunCompletedProbes", { last_probes_count: out.last_probes_count, last_renewed_count: out.last_renewed_count, last_crls_count: out.last_crls_count })
      );
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyAudit() {
    setBusy(true);
    try {
      const out = await apiRequest<{ valid: boolean; verified_entries: number }>("/api/v1/audit/verify");
      setAuditResult(out);
      pushToast("ok", t("system.sha256HashChain", { verified_entries: out.verified_entries }));
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  // ===========================================================================
  // LOGIN VIEW
  // ===========================================================================
  if (!token || !me) {
    return (
      <div className="min-h-screen flex items-center justify-center p-6 bg-slate-950 text-slate-100 relative overflow-hidden">
        <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,_var(--tw-gradient-stops))] from-sky-900/25 via-slate-950 to-slate-950 pointer-events-none" />
        <div className="w-full max-w-md relative z-10 bg-slate-900/90 backdrop-blur-xl border border-slate-800 rounded-2xl shadow-2xl p-8">
          <div className="flex items-center justify-between mb-6">
            <div className="flex items-center gap-3">
              <div className="w-11 h-11 rounded-xl bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-sky-400">
                <Shield className="w-6 h-6" />
              </div>
              <div>
                <h1 className="text-xl font-bold tracking-tight text-white">AutoCert</h1>
                <p className="text-xs text-slate-400">{t("login.enterprisePkiAcmeAutomation")}</p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setLang(lang === "de" ? "en" : "de")}
                className="px-2 py-1 text-xs font-semibold rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer"
              >
                {lang.toUpperCase()}
              </button>
              <span className="px-2.5 py-1 text-xs font-semibold rounded-full bg-amber-500/25 text-amber-200 border border-amber-400/40">
                v0.9.4-alpha
              </span>
            </div>
          </div>

          {loginError && (
            <div className="mb-5 p-3.5 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-300 text-sm flex items-start gap-2.5">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{loginError}</span>
            </div>
          )}

          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">{t("login.usernameUpn")}</label>
              <input
                value={loginUser}
                onChange={(e) => setLoginUser(e.target.value)}
                required
                autoFocus
                className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-sm text-white focus:outline-none focus:border-sky-500"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">{t("login.password")}</label>
              <input
                type="password"
                value={loginPass}
                onChange={(e) => setLoginPass(e.target.value)}
                required
                placeholder="••••••••••••"
                className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-sm text-white focus:outline-none focus:border-sky-500"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                {t("login.authenticatorTotpCode")}{" "}
                <span className="text-slate-500">{t("login.ifEnabled")}</span>
              </label>
              <input
                value={loginTotp}
                onChange={(e) => setLoginTotp(e.target.value)}
                maxLength={6}
                placeholder="123456"
                className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-sm text-white tracking-widest focus:outline-none focus:border-sky-500"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="w-full py-2.5 px-4 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white font-semibold text-sm transition cursor-pointer shadow-lg shadow-sky-900/30"
            >
              {busy ? t("login.signingIn") : t("login.signSecurely")}
            </button>
          </form>

          <div className="mt-6 pt-5 border-t border-slate-800/80 flex items-center justify-between text-xs text-slate-400">
            <span>{t("login.isolatedListeners8443")}</span>
            <span>{t("login.postgresql17RlsReady")}</span>
          </div>
        </div>
      </div>
    );
  }

  const activeTenant = tenants.find((x) => x.id === selectedTenantId);
  const rootCAs = cas.filter((c) => c.ca_type === "root");
  const subCAs = cas.filter((c) => c.ca_type !== "root");

  const navGroups: { title: string; items: { id: TabKey; label: string; icon: React.ReactNode; badge?: string; alert?: boolean }[] }[] = [
    {
      title: t("app.overview"),
      items: [
        { id: "dashboard", label: t("app.dashboardStatus"), icon: <LayoutDashboard className="w-4 h-4" /> },
      ],
    },
    {
      title: t("app.certificatesPki"),
      items: [
        {
          id: "public_acme",
          label: t("common.publicSslDns"),
          icon: <Globe className="w-4 h-4" />,
          badge: sysSettings && !sysSettings.public_acme_enabled ? (t("app.off")) : "DNS-01",
        },
        {
          id: "pki",
          label: t("common.internalCa"),
          icon: <Award className="w-4 h-4" />,
          badge: sysSettings && !sysSettings.internal_pki_enabled ? (t("app.off")) : String(cas.length),
        },
        {
          id: "ad_enroll",
          label: t("common.windowsAdGpo"),
          icon: <Laptop className="w-4 h-4" />,
          badge: sysSettings && !sysSettings.win_ca_enabled ? (t("app.off")) : (sysSettings?.win_ca_listen_addr || ":8445"),
        },
        { id: "vault", label: t("app.vaultPfxCrl"), icon: <FileKey2 className="w-4 h-4" />, badge: String(certs.length) },
      ],
    },
    {
      title: t("app.infrastructureNet"),
      items: [
        { id: "targets", label: t("common.rolloutAgents"), icon: <ServerCog className="w-4 h-4" /> },
        { id: "monitoring", label: t("common.monitoringSso"), icon: <Activity className="w-4 h-4" /> },
        {
          id: "firewall",
          label: t("common.firewallMatrix"),
          icon: <Network className="w-4 h-4" />,
          badge: fwHint ? (t("app.review")) : undefined,
          alert: Boolean(fwHint),
        },
      ],
    },
    {
      title: "System",
      items: [
        { id: "tenants", label: t("app.tenants"), icon: <Building2 className="w-4 h-4" />, badge: String(tenants.length) },
        { id: "users", label: t("app.usersRbac"), icon: <Users className="w-4 h-4" /> },
        { id: "account", label: t("app.accountMfa"), icon: <UserCheck className="w-4 h-4" />, badge: me.totp_enabled ? "MFA" : undefined },
        { id: "system", label: t("app.systemAudit"), icon: <Database className="w-4 h-4" /> },
      ],
    },
  ];
  const navItems = navGroups.flatMap((g) => g.items);

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Toast Notifications */}
      <div className="fixed top-4 right-4 z-50 space-y-2.5 max-w-md">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`flex items-start gap-3 px-4 py-3 rounded-xl shadow-xl border text-sm font-medium backdrop-blur-md ${
              t.kind === "ok"
                ? "bg-emerald-950/90 border-emerald-500/40 text-emerald-200"
                : "bg-rose-950/90 border-rose-500/40 text-rose-200"
            }`}
          >
            {t.kind === "ok" ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            ) : (
              <XCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            )}
            <span>{t.text}</span>
          </div>
        ))}
      </div>

      {/* Sidebar */}
      <aside className="w-72 shrink-0 border-r border-slate-200 dark:border-slate-800/80 bg-white dark:bg-slate-900/70 flex flex-col justify-between p-4">
        <div>
          <div className="flex items-center justify-between px-2 py-2 mb-6">
            <div className="flex items-center gap-2.5">
              <div className="w-9 h-9 rounded-xl bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-sky-500 dark:text-sky-400">
                <Shield className="w-5 h-5" />
              </div>
              <div>
                <div className="font-bold tracking-tight text-base">AutoCert</div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400">{t("app.zeroInboundPkiSuite")}</div>
              </div>
            </div>
            <span className="px-2 py-0.5 text-[11px] font-mono font-semibold rounded-md bg-amber-100 text-amber-900 dark:bg-amber-500/25 dark:text-amber-200 border border-amber-400/50">
              {sys?.version || "0.9.0-alpha"}
            </span>
          </div>

          <nav className="space-y-4">
            {navGroups.map((grp) => (
              <div key={grp.title}>
                <div className="px-3 mb-1 text-[10px] font-bold uppercase tracking-wider text-slate-400 dark:text-slate-500">
                  {grp.title}
                </div>
                <div className="space-y-0.5">
                  {grp.items.map((item) => {
                    const active = activeTab === item.id;
                    return (
                      <button
                        key={item.id}
                        onClick={() => setActiveTab(item.id)}
                        className={`w-full flex items-center justify-between px-3 py-2 rounded-xl text-sm font-medium transition cursor-pointer ${
                          active
                            ? "bg-sky-500/15 text-sky-600 dark:text-sky-300 border border-sky-500/30"
                            : "text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 border border-transparent"
                        }`}
                      >
                        <span className="flex items-center gap-2.5 min-w-0">
                          <span className="shrink-0">{item.icon}</span>
                          <span className="truncate">{item.label}</span>
                        </span>
                        {item.badge && (
                          <span
                            className={`shrink-0 ml-2 px-2 py-0.5 text-[11px] rounded-full font-semibold ${
                              item.alert
                                ? "bg-amber-500 text-slate-950 animate-pulse"
                                : "bg-slate-200 dark:bg-slate-800 text-slate-700 dark:text-slate-300"
                            }`}
                          >
                            {item.badge}
                          </span>
                        )}
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </nav>
        </div>

        {/* Alpha Roadmap Box */}
        <div className="p-3.5 rounded-xl bg-slate-100 dark:bg-slate-950/80 border border-slate-200 dark:border-slate-800 text-xs space-y-1.5">
          <div className="flex items-center gap-1.5 font-semibold text-sky-600 dark:text-sky-400">
            <Sparkles className="w-3.5 h-3.5" />
            <span>{t("app.systemStatus")}</span>
          </div>
          <p className="text-slate-700 dark:text-slate-300 leading-relaxed">
            {t("app.activeVersion")} <strong>{sys?.version || "0.9.0-alpha"}</strong>
            <br />
            {t("app.n4PortIsolationActive")}
          </p>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Topbar */}
        <header className="h-16 border-b border-slate-200 dark:border-slate-800/80 bg-white/80 dark:bg-slate-900/60 backdrop-blur-md px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              {t("app.tenant")}
            </span>
            <select
              value={selectedTenantId}
              onChange={(e) => handleSelectTenant(e.target.value)}
              className="px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm font-medium focus:outline-none focus:border-sky-500"
            >
              {tenants.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name} ({t.slug})
                </option>
              ))}
            </select>

            {sys?.postgres_connected ? (
              <span className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-emerald-500/15 text-emerald-600 dark:text-emerald-300 border border-emerald-500/30">
                <Database className="w-3.5 h-3.5" /> PostgreSQL 17
              </span>
            ) : sys?.storage_backend === "sqlite" ? (
              <span className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-emerald-500/15 text-emerald-600 dark:text-emerald-300 border border-emerald-500/30">
                <Database className="w-3.5 h-3.5" /> SQLite (WAL)
              </span>
            ) : null}

            {sys?.db_encryption_enabled ? (
              <span className="hidden lg:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-sky-500/15 text-sky-600 dark:text-sky-300 border border-sky-500/30">
                <Lock className="w-3.5 h-3.5" /> DB: AES-256-GCM
              </span>
            ) : (
              <span className="hidden lg:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-amber-100 text-amber-900 dark:bg-amber-500/25 dark:text-amber-200 border border-amber-400/50">
                <Unlock className="w-3.5 h-3.5" /> {t("app.dbPlaintextV0")}
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => setQuickstartOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 text-xs font-semibold hover:bg-emerald-500/20 cursor-pointer"
            >
              <Compass className="w-3.5 h-3.5" /> Quickstart
            </button>
            <button
              onClick={() => setHelpOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300 text-xs font-semibold hover:bg-sky-500/20 cursor-pointer"
            >
              <HelpCircle className="w-3.5 h-3.5" /> {t("app.helpChangelog")}
            </button>
            <button
              onClick={() => loadTenantScopedData(selectedTenantId, token)}
              title={t("app.refreshData")}
              className="p-2 rounded-xl border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
            <button
              onClick={() => setLang(lang === "de" ? "en" : "de")}
              className="px-2.5 py-1.5 rounded-xl border border-slate-200 dark:border-slate-800 text-xs font-semibold hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              {lang.toUpperCase()}
            </button>
            <button
              onClick={() => setDark(!dark)}
              className="p-2 rounded-xl border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              {dark ? <Sun className="w-4 h-4 text-amber-300" /> : <Moon className="w-4 h-4 text-slate-700" />}
            </button>
            <div className="h-5 w-px bg-slate-200 dark:bg-slate-800 mx-1" />
            <span className="text-xs font-medium text-slate-600 dark:text-slate-300 hidden sm:inline">
              {me.username}
            </span>
            <button
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-200/70 dark:bg-slate-800 hover:bg-rose-500/20 hover:text-rose-300 text-xs font-semibold transition cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" /> {t("app.signOut")}
            </button>
          </div>
        </header>

        {/* Firewall-Änderungshinweis (Bestätigung erforderlich) */}
        {fwHint && (
          <div className="mx-6 mt-4 p-3.5 rounded-xl bg-amber-100 dark:bg-amber-950/70 border-2 border-amber-500 text-slate-900 dark:text-amber-100 flex flex-wrap items-center justify-between gap-3 text-xs shadow-sm">
            <div className="flex items-center gap-2.5">
              <Network className="w-4 h-4 text-amber-700 dark:text-amber-300 shrink-0" />
              <span>
                <strong>{t("app.firewallMatrixReviewRequired")}</strong>{" "}
                {t("app.systemChangePleaseReview", { fwHint })}
              </span>
            </div>
            <div className="flex items-center gap-2">
              {activeTab !== "firewall" && (
                <button
                  onClick={() => setActiveTab("firewall")}
                  className="px-3 py-1.5 rounded-lg bg-slate-900 dark:bg-slate-800 hover:bg-slate-800 text-white font-semibold cursor-pointer"
                >
                  {t("app.openFirewallMatrix")}
                </button>
              )}
              <button
                onClick={acknowledgeFirewallHint}
                className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white font-semibold cursor-pointer"
              >
                {t("app.acknowledge")}
              </button>
            </div>
          </div>
        )}

        {/* Page Content */}
        <main className="p-6 max-w-7xl w-full mx-auto space-y-6">
          {/* ==================== TAB 1: DASHBOARD ==================== */}
          {activeTab === "public_acme" && (
            <PublicAcmeView
              tenantId={selectedTenantId}
             
              onChanged={() => {
                notifyFirewallChange(t("app.publicAcmeDns01"));
                return loadTenantScopedData(selectedTenantId, token);
              }}
              pushToast={pushToast}
            />
          )}

          {activeTab === "vault" && (
            <VaultAndCrlView
              tenantId={selectedTenantId}
             
              cas={cas}
              certs={certs}
              onChanged={() => {
                notifyFirewallChange(t("app.vaultCrlPublisher"));
                return loadTenantScopedData(selectedTenantId, token);
              }}
              pushToast={pushToast}
            />
          )}

          {activeTab === "dashboard" && (
            <>
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h2 className="text-2xl font-bold tracking-tight">
                    {activeTenant ? activeTenant.name : t("dashboard.systemOverview")}
                  </h2>
                  <p className="text-sm text-slate-500 dark:text-slate-400">
                    {t("dashboard.activeTenant")} <code className="text-sky-500">{activeTenant?.slug}</code> ·{" "}
                    {t("common.contact")} {activeTenant?.contact_email}
                  </p>
                </div>
                <div className="flex gap-2.5">
                  <button
                    onClick={() => setActiveTab("tenants")}
                    className="inline-flex items-center gap-2 px-3.5 py-2 rounded-xl bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 text-sm font-medium cursor-pointer"
                  >
                    <Plus className="w-4 h-4" /> {t("dashboard.newTenant")}
                  </button>
                  <button
                    onClick={() => setActiveTab("pki")}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer shadow-lg shadow-sky-900/20"
                  >
                    <Award className="w-4 h-4" /> {t("dashboard.createCaCertificate")}
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                  <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    {t("dashboard.validCertificates")}
                  </div>
                  <div className="text-3xl font-extrabold mt-2 text-emerald-500 tabular-nums">
                    {summary?.valid_certificates ?? 0}
                  </div>
                </div>
                <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                  <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    {t("dashboard.expiringWarning21d")}
                  </div>
                  <div className="text-3xl font-extrabold mt-2 text-amber-400 tabular-nums">
                    {summary?.expiring_warning ?? 0}
                  </div>
                </div>
                <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                  <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    {t("dashboard.criticalMismatch")}
                  </div>
                  <div className="text-3xl font-extrabold mt-2 text-rose-500 tabular-nums">
                    {(summary?.expiring_critical ?? 0) + (summary?.unhealthy_targets ?? 0)}
                  </div>
                </div>
                <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                  <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    {t("dashboard.internalCasSubCas")}
                  </div>
                  <div className="text-3xl font-extrabold mt-2 text-sky-400 tabular-nums">{cas.length}</div>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
                  <h3 className="font-semibold text-base flex items-center gap-2">
                    <Activity className="w-4 h-4 text-sky-400" /> {t("dashboard.physical4PortListener")}
                  </h3>
                  <div className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                    <div className="py-2.5 flex items-center justify-between">
                      <span>{t("dashboard.adminWebguiCliRest")}</span>
                      <code className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-sky-400">
                        HTTPS {sys?.listeners.admin_https}
                      </code>
                    </div>
                    <div className="py-2.5 flex items-center justify-between">
                      <span>{t("dashboard.internalRfc8555Acme")}</span>
                      <code className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-sky-400">
                        HTTPS {sys?.listeners.enroll_acme_mtls}
                      </code>
                    </div>
                    <div className="py-2.5 flex items-center justify-between">
                      <span>{t("dashboard.windowsCaAdGpo")}</span>
                      <code className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-purple-400">
                        HTTPS :8445
                      </code>
                    </div>
                    <div className="py-2.5 flex items-center justify-between">
                      <span>{t("dashboard.readOnlyRfc5280")}</span>
                      <code className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-emerald-400">
                        HTTP {sys?.listeners.crl_ocsp_http}
                      </code>
                    </div>
                  </div>
                </div>

                <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
                  <h3 className="font-semibold text-base">{t("dashboard.recentAuditEventsSha")}</h3>
                  {audits.length === 0 ? (
                    <p className="text-sm text-slate-500">{t("dashboard.entriesSelectedContextYet")}</p>
                  ) : (
                    <div className="space-y-2">
                      {audits.slice(0, 5).map((a) => (
                        <div
                          key={a.seq}
                          className="flex items-center justify-between text-xs p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                        >
                          <div>
                            <span className="font-semibold text-sky-400 mr-2">#{a.seq}</span>
                            <code className="font-semibold">{a.action}</code>
                            <span className="text-slate-400 ml-2">{t("dashboard.by")} {a.actor}</span>
                          </div>
                          <code className="text-slate-500">{a.entry_hash.slice(0, 12)}…</code>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </>
          )}

          {/* ==================== TAB 2: TENANTS ==================== */}
          {activeTab === "tenants" && (
            <div className="grid grid-cols-1 lg:grid-cols-5 gap-6">
              <div className="lg:col-span-2 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <h3 className="text-lg font-bold mb-1">{t("tenants.createNewTenant")}</h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mb-5">
                  {t("tenants.eachTenantReceivesDedicated")}
                </p>
                <form onSubmit={handleCreateTenant} className="space-y-4">
                  <div>
                    <label className="block text-xs font-medium mb-1">{t("tenants.companyTenantName")}</label>
                    <input
                      value={tName}
                      onChange={(e) => {
                        setTName(e.target.value);
                        if (!tSlugTouched) setTSlug(previewSlug(e.target.value));
                      }}
                      required
                      placeholder={t("tenants.eGExampleTech")}
                      className="w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium mb-1">{t("tenants.technicalSlugUrlIdentifier")}</label>
                    <input
                      value={tSlug}
                      onChange={(e) => {
                        setTSlugTouched(true);
                        setTSlug(previewSlug(e.target.value));
                      }}
                      required
                      placeholder="muster-technik-ag"
                      className="w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium mb-1">{t("tenants.contactEMail")}</label>
                    <input
                      type="email"
                      value={tEmail}
                      onChange={(e) => setTEmail(e.target.value)}
                      required
                      placeholder="it@muster-technik.ch"
                      className="w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={busy}
                    className="w-full py-2.5 px-4 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white font-semibold text-sm cursor-pointer"
                  >
                    {t("tenants.createTenantPostgresql")}
                  </button>
                </form>
              </div>

              <div className="lg:col-span-3 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <h3 className="text-lg font-bold mb-4">{t("tenants.activeTenants")} ({tenants.length})</h3>
                <div className="space-y-3">
                  {tenants.map((ten) => {
                    const isSelected = ten.id === selectedTenantId;
                    const isEncrypted = ten.wrapped_dek?.v === 1;
                    return (
                      <div
                        key={ten.id}
                        className={`p-4 rounded-xl border flex items-center justify-between gap-4 ${
                          isSelected
                            ? "bg-sky-500/10 border-sky-500/40"
                            : "bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800"
                        }`}
                      >
                        <div>
                          <div className="font-semibold flex items-center gap-2">
                            {ten.name}
                            <code className="text-xs px-2 py-0.5 rounded bg-slate-200 dark:bg-slate-800 text-sky-400">
                              {ten.slug}
                            </code>
                          </div>
                          <div className="text-xs text-slate-500 mt-1">
                            {ten.contact_email} {t("tenants.dekStorage")}{" "}
                            <strong>{isEncrypted ? "AES-256-GCM (v=1)" : "Klartext in DB (v=0)"}</strong>
                          </div>
                        </div>
                        <button
                          onClick={() => handleSelectTenant(ten.id)}
                          className={`px-3 py-1.5 rounded-xl text-xs font-semibold cursor-pointer ${
                            isSelected
                              ? "bg-sky-600 text-white"
                              : "bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700"
                          }`}
                        >
                          {isSelected ? t("tenants.selected") : t("tenants.select")}
                        </button>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          )}

          {/* ==================== TAB 3: PKI & CERTS ==================== */}
          {activeTab === "pki" && (
            <div className="space-y-6">
              {/* Sub-Navigation für Interne CA */}
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h2 className="text-2xl font-bold tracking-tight flex items-center gap-2.5">
                    <Award className="w-6 h-6 text-sky-500" /> {t("pki.internalCaCertificates")}
                  </h2>
                  <p className="text-sm text-slate-500 dark:text-slate-400">
                    {t("pki.n2TierPkiManagement")}
                  </p>
                </div>
                <SubTabBar
                  activeId={pkiSubTab}
                  onChange={setPkiSubTab}
                  tabs={[
                    {
                      id: "overview",
                      label: `1. ${t("pki.casIssueCert")}`,
                      count: cas.length,
                      icon: <Award className="w-3.5 h-3.5" />,
                    },
                    {
                      id: "setup",
                      label: `2. ${t("pki.rootSubCaSetup")}`,
                      icon: <Shield className="w-3.5 h-3.5" />,
                    },
                    {
                      id: "eab",
                      label: `3. ${t("pki.internalAcmeEab")}`,
                      icon: <KeyRound className="w-3.5 h-3.5" />,
                    },
                  ]}
                />
              </div>

              {/* Grafische 2-Tier PKI-Hierarchie (nur im Setup-Tab) */}
              {pkiSubTab === "setup" && (
              <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-bold flex items-center gap-2">
                    <Award className="w-4 h-4 text-sky-500" />
                    {t("pki.n2TierPkiArchitecture")}
                  </h3>
                  <span className="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-sky-500/15 text-sky-700 dark:text-sky-300">
                    {t("pki.supportsInternalRootCa")}
                  </span>
                </div>
                <div className="overflow-x-auto">
                  <svg viewBox="0 0 920 135" className="w-full min-w-[660px] h-auto select-none">
                    <defs>
                      <marker id="pkiArr" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
                        <path d="M0,0 L7,3.5 L0,7 Z" fill="#0284c7" />
                      </marker>
                    </defs>
                    <rect x="12" y="18" width="250" height="98" rx="12" className="fill-amber-50/70 dark:fill-amber-950/20 stroke-amber-500/70" strokeWidth="1.5" />
                    <text x="28" y="42" className="fill-amber-900 dark:fill-amber-200 text-[12px] font-bold">{t("pki.n1RootCaOffline")}</text>
                    <text x="28" y="61" className="fill-slate-700 dark:fill-slate-300 text-[10px]">• {t("pki.autocertRootArgon2idLocked")}</text>
                    <text x="28" y="78" className="fill-slate-700 dark:fill-slate-300 text-[10px]">• {t("pki.externalXcaOpensslEasy")}</text>
                    <text x="28" y="96" className="fill-slate-500 dark:fill-slate-400 text-[10px]">{t("pki.signsSubCasOnly")}</text>

                    <rect x="335" y="18" width="250" height="98" rx="12" className="fill-sky-50 dark:fill-sky-950/30 stroke-sky-500" strokeWidth="1.6" />
                    <text x="351" y="42" className="fill-sky-800 dark:fill-sky-200 text-[12px] font-bold">{t("pki.n2IssuingSubCa")}</text>
                    <text x="351" y="61" className="fill-slate-700 dark:fill-slate-300 text-[10px]">• {t("pki.issuesTlsClientVpn")}</text>
                    <text x="351" y="78" className="fill-slate-700 dark:fill-slate-300 text-[10px]">• {t("pki.internalAcmeServer8444")}</text>
                    <text x="351" y="96" className="fill-slate-500 dark:fill-slate-400 text-[10px]">• {t("pki.publishesCrlOcsp8080")}</text>

                    <rect x="658" y="18" width="248" height="98" rx="12" className="fill-emerald-50/70 dark:fill-emerald-950/20 stroke-emerald-500/70" strokeWidth="1.5" />
                    <text x="674" y="42" className="fill-emerald-800 dark:fill-emerald-300 text-[12px] font-bold">{t("pki.n3EndpointsServices")}</text>
                    <text x="674" y="61" className="fill-slate-700 dark:fill-slate-300 text-[10px]">• Firewalls, Proxmox, vCenter, NGINX</text>
                    <text x="674" y="78" className="fill-slate-700 dark:fill-slate-300 text-[10px]">• {t("pki.windowsAdComputersUsers")}</text>
                    <text x="674" y="96" className="fill-slate-500 dark:fill-slate-400 text-[10px]">• {t("pki.checkRevocationViaHttp")}</text>

                    <line x1="262" y1="67" x2="331" y2="67" stroke="#0284c7" strokeWidth="2" markerEnd="url(#pkiArr)" />
                    <line x1="585" y1="67" x2="654" y2="67" stroke="#0284c7" strokeWidth="2" markerEnd="url(#pkiArr)" />
                  </svg>
                </div>
              </div>
              )}

              {pkiSubTab === "setup" && (
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* Root CA */}
                <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                  <h3 className="text-base font-bold mb-1">{t("pki.n1CreateOwnRoot")}</h3>
                  <p className="text-xs text-slate-400 mb-4">
                    {t("pki.lockedRootPassphraseArgon2id")}
                  </p>
                  <form onSubmit={handleCreateRootCA} className="space-y-3">
                    <div className="grid grid-cols-2 gap-3">
                      <input
                        placeholder={t("pki.commonNameEG")}
                        value={rcaCN}
                        onChange={(e) => setRcaCN(e.target.value)}
                        required
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                      <input
                        placeholder={t("pki.organizationEGExample")}
                        value={rcaOrg}
                        onChange={(e) => setRcaOrg(e.target.value)}
                        required
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                    </div>
                    <div className="grid grid-cols-2 gap-3">
                      <input
                        placeholder={t("pki.slugOptionalEG")}
                        value={rcaSlug}
                        onChange={(e) => setRcaSlug(e.target.value)}
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                      />
                      <select
                        value={rcaAlg}
                        onChange={(e) => setRcaAlg(e.target.value)}
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      >
                        <option value="ECDSA-P384">ECDSA P-384</option>
                        <option value="RSA-4096">RSA 4096</option>
                        <option value="ECDSA-P256">ECDSA P-256</option>
                      </select>
                    </div>
                    <div className="grid grid-cols-2 gap-3">
                      <input
                        placeholder={t("pki.orgUnitOuOptional")}
                        value={rcaOrgUnit}
                        onChange={(e) => setRcaOrgUnit(e.target.value)}
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                      <div className="grid grid-cols-2 gap-2">
                        <input
                          placeholder={t("pki.countryCh")}
                          maxLength={2}
                          value={rcaCountry}
                          onChange={(e) => setRcaCountry(e.target.value.toUpperCase())}
                          className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                        />
                        <input
                          type="number"
                          min={5}
                          max={30}
                          value={rcaYears}
                          onChange={(e) => setRcaYears(Number(e.target.value))}
                          title={t("pki.validityYears")}
                          className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                        />
                      </div>
                    </div>
                    <input
                      placeholder={t("pki.localityOptionalEG")}
                      value={rcaLocality}
                      onChange={(e) => setRcaLocality(e.target.value)}
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                    />
                    <input
                      type="password"
                      minLength={12}
                      placeholder={t("pki.rootOfflinePassphraseMin")}
                      value={rcaPass}
                      onChange={(e) => setRcaPass(e.target.value)}
                      required
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                    />
                    <button
                      type="submit"
                      disabled={busy}
                      className="w-full py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
                    >
                      {t("pki.createRootCa")}
                    </button>
                  </form>
                </div>

                {/* Issuing Sub-CA */}
                <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                  <h3 className="text-base font-bold mb-1">{t("pki.n2DeriveIssuingSub")}</h3>
                  <p className="text-xs text-slate-400 mb-4">
                    {t("pki.selectInternalRootCa")}
                  </p>
                  <form onSubmit={handleCreateSubCA} className="space-y-3">
                    <select
                      value={scaParent}
                      onChange={(e) => setScaParent(e.target.value)}
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                    >
                      <option value="">{t("pki.externalCsrXcaOpenssl")}</option>
                      {rootCAs.map((r) => (
                        <option key={r.id} value={r.id}>
                          {t("pki.internalRootCa")} {r.common_name} ({r.slug})
                        </option>
                      ))}
                    </select>
                    {scaParent && (
                      <input
                        type="password"
                        placeholder={t("pki.passphraseSelectedRootCa")}
                        value={scaPass}
                        onChange={(e) => setScaPass(e.target.value)}
                        required
                        className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                    )}
                    <div className="grid grid-cols-2 gap-3">
                      <input
                        placeholder={t("pki.subCaCommonName")}
                        value={scaCN}
                        onChange={(e) => setScaCN(e.target.value)}
                        required
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                      <input
                        placeholder={t("pki.subCaSlugE")}
                        value={scaSlug}
                        onChange={(e) => setScaSlug(e.target.value)}
                        required
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                      />
                    </div>
                    <div className="grid grid-cols-3 gap-2">
                      <input
                        placeholder={t("pki.organizationO")}
                        value={scaOrg}
                        onChange={(e) => setScaOrg(e.target.value)}
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                      <input
                        placeholder={t("pki.orgUnitOu")}
                        value={scaOrgUnit}
                        onChange={(e) => setScaOrgUnit(e.target.value)}
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                      <input
                        placeholder={t("pki.countryCh")}
                        maxLength={2}
                        value={scaCountry}
                        onChange={(e) => setScaCountry(e.target.value.toUpperCase())}
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                      />
                    </div>
                    <div className="grid grid-cols-2 gap-3">
                      <select
                        value={scaAlg}
                        onChange={(e) => setScaAlg(e.target.value)}
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      >
                        <option value="ECDSA-P256">ECDSA P-256</option>
                        <option value="ECDSA-P384">ECDSA P-384</option>
                        <option value="RSA-4096">RSA 4096</option>
                        <option value="RSA-2048">RSA 2048</option>
                      </select>
                      <input
                        type="number"
                        min={1}
                        max={20}
                        value={scaYears}
                        onChange={(e) => setScaYears(Number(e.target.value))}
                        title={t("pki.validityYears")}
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      <input
                        placeholder={t("pki.permittedDnsDomainsOptional")}
                        value={scaDomains}
                        onChange={(e) => setScaDomains(e.target.value)}
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs font-mono"
                      />
                      <input
                        placeholder={t("pki.customCrlUrlsOptional")}
                        value={scaCustomCRLs}
                        onChange={(e) => setScaCustomCRLs(e.target.value)}
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs font-mono"
                      />
                    </div>
                    <button
                      type="submit"
                      disabled={busy}
                      className="w-full py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
                    >
                      {scaParent ? t("pki.signActivateIssuingSub") : t("pki.generateSubCaCsr")}
                    </button>
                  </form>
                  {generatedCSR && (
                    <pre className="mt-3 p-3 rounded-xl bg-slate-950 text-xs text-emerald-300 overflow-x-auto">
                      {generatedCSR}
                    </pre>
                  )}
                </div>
              </div>
              )}

              {/* CA List (Sub-Tab overview) */}
              {pkiSubTab === "overview" && (
              <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <h3 className="text-base font-bold mb-3">{t("pki.existingCasRevocationEndpoints")}</h3>
                {cas.length === 0 ? (
                  <p className="text-sm text-slate-400">{t("pki.caCreatedTenantYet")}</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead>
                        <tr className="text-left text-xs text-slate-400 border-b border-slate-800">
                          <th className="py-2">{t("pki.nameSlug")}</th>
                          <th className="py-2">{t("pki.type")}</th>
                          <th className="py-2">{t("common.status")}</th>
                          <th className="py-2">{t("pki.crlOcspEndpoints")}</th>
                          <th className="py-2">{t("pki.publicDownloadGpoIntune")}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                        {cas.map((ca) => (
                          <tr key={ca.id}>
                            <td className="py-3 font-medium">
                              {ca.common_name} <code className="text-xs text-sky-400 ml-1">({ca.slug})</code>
                            </td>
                            <td className="py-3 text-xs font-mono">{ca.ca_type}</td>
                            <td className="py-3">
                              <span className="px-2 py-0.5 text-xs rounded-full bg-emerald-500/15 text-emerald-400">
                                {ca.status}
                              </span>
                            </td>
                            <td className="py-3 text-xs font-mono text-slate-400">
                              http://localhost:8080/crl/{ca.slug}.crl · /ocsp/{ca.slug}
                            </td>
                            <td className="py-3">
                              <div className="flex flex-wrap gap-1.5">
                                {ca.cert_pem && (
                                  <button
                                    type="button"
                                    onClick={() => downloadPEMFile(`${ca.slug}.crt`, ca.cert_pem || "")}
                                    className="px-2.5 py-1 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-[11px] font-semibold cursor-pointer"
                                  >
                                    {t("pki.publicCrt")}
                                  </button>
                                )}
                                {ca.chain_pem && ca.ca_type !== "root" && (
                                  <button
                                    type="button"
                                    onClick={() => downloadPEMFile(`${ca.slug}-chain.pem`, ca.chain_pem || "")}
                                    className="px-2.5 py-1 rounded-lg bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 text-[11px] font-semibold cursor-pointer"
                                  >
                                    {t("pki.chainPem")}
                                  </button>
                                )}
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
                <details className="mt-4 rounded-xl border border-sky-500/30 bg-sky-500/5 p-3.5 text-xs">
                  <summary className="font-semibold text-sky-700 dark:text-sky-300 cursor-pointer select-none">
                    {t("pki.distributingPublicCaCertificates")}
                  </summary>
                  <div className="mt-2.5 grid grid-cols-1 md:grid-cols-3 gap-3 text-slate-700 dark:text-slate-300">
                    <div className="p-2.5 rounded-lg bg-white/70 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                      <div className="font-bold mb-1">Windows AD (GPO)</div>
                      <p>{t("pki.computerConfigurationPoliciesWindows")}</p>
                    </div>
                    <div className="p-2.5 rounded-lg bg-white/70 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                      <div className="font-bold mb-1">Microsoft Intune</div>
                      <p>{t("pki.devicesConfigurationCreateProfile")}</p>
                    </div>
                    <div className="p-2.5 rounded-lg bg-white/70 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                      <div className="font-bold mb-1">Linux / macOS / Appliances</div>
                      <p>{t("pki.linuxCopyCrtUsr")}</p>
                    </div>
                  </div>
                </details>
              </div>
              )}

              {/* Issue Cert (overview) & EAB (eab) */}
              {pkiSubTab === "overview" && (
              <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 max-w-2xl">
                  <h3 className="text-base font-bold mb-3">{t("pki.issueInternalCertificate")}</h3>
                  <form onSubmit={handleIssueInternalCert} className="space-y-3">
                    <select
                      value={certSubCA}
                      onChange={(e) => setCertSubCA(e.target.value)}
                      required
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                    >
                      <option value="">{t("common.selectActiveIssuingSub")}</option>
                      {subCAs.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.common_name} ({s.slug})
                        </option>
                      ))}
                    </select>
                    <div className="grid grid-cols-2 gap-3">
                      <input
                        placeholder={t("pki.displayNameEG")}
                        value={certName}
                        onChange={(e) => setCertName(e.target.value)}
                        required
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                      <select
                        value={certProfile}
                        onChange={(e) => setCertProfile(e.target.value)}
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      >
                        <option value="tls_server">TLS Server</option>
                        <option value="tls_server_client">TLS Server + Client (mTLS)</option>
                        <option value="domain_controller">Windows DC (LDAPS + KDC)</option>
                        <option value="exchange_mail">Microsoft Exchange</option>
                        <option value="nps_radius">Windows NPS (RADIUS 802.1X)</option>
                        <option value="tls_client">TLS Client (Agent mTLS)</option>
                      </select>
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                      <input
                        placeholder={t("pki.commonNameFqdnE")}
                        value={certCN}
                        onChange={(e) => setCertCN(e.target.value)}
                        required
                        className="sm:col-span-2 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                      />
                      <select
                        value={certKeyAlg}
                        onChange={(e) => setCertKeyAlg(e.target.value)}
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                      >
                        <option value="ECDSA-P256">ECDSA P-256</option>
                        <option value="ECDSA-P384">ECDSA P-384</option>
                        <option value="RSA-2048">RSA 2048</option>
                        <option value="RSA-4096">RSA 4096</option>
                      </select>
                    </div>
                    <div className="grid grid-cols-3 gap-3">
                      <input
                        placeholder={t("pki.dnsSansCommaSeparated")}
                        value={certSANs}
                        onChange={(e) => setCertSANs(e.target.value)}
                        className="col-span-2 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                      />
                      <input
                        type="number"
                        value={certDays}
                        onChange={(e) => setCertDays(Number(e.target.value))}
                        placeholder={t("pki.days")}
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <input
                        placeholder={t("pki.ipSansEG")}
                        value={certSANIPs}
                        onChange={(e) => setCertSANIPs(e.target.value)}
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                      />
                      <input
                        placeholder={t("pki.emailSansEG")}
                        value={certSANEmails}
                        onChange={(e) => setCertSANEmails(e.target.value)}
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                      />
                    </div>
                    <details className="rounded-xl border border-slate-200 dark:border-slate-800 px-3 py-2 bg-slate-50/70 dark:bg-slate-950/60">
                      <summary className="text-xs font-semibold text-slate-600 dark:text-slate-300 cursor-pointer select-none">
                        {t("pki.optionalSubjectCmdbFields")}
                      </summary>
                      <div className="mt-2.5 grid grid-cols-1 sm:grid-cols-3 gap-2">
                        <input
                          placeholder={t("pki.organizationO")}
                          value={certSubjOrg}
                          onChange={(e) => setCertSubjOrg(e.target.value)}
                          className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs"
                        />
                        <input
                          placeholder={t("pki.orgUnitOu")}
                          value={certSubjOU}
                          onChange={(e) => setCertSubjOU(e.target.value)}
                          className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs"
                        />
                        <input
                          placeholder={t("pki.countryCEG")}
                          value={certSubjCountry}
                          onChange={(e) => setCertSubjCountry(e.target.value)}
                          className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                        />
                      </div>
                      <div className="mt-2 grid grid-cols-1 sm:grid-cols-2 gap-2">
                        <input
                          placeholder={t("pki.responsibleOwner")}
                          value={certOwner}
                          onChange={(e) => setCertOwner(e.target.value)}
                          className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs"
                        />
                        <input
                          placeholder={t("pki.notesTicketRef")}
                          value={certNotes}
                          onChange={(e) => setCertNotes(e.target.value)}
                          className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs"
                        />
                      </div>
                    </details>
                    <button
                      type="submit"
                      disabled={busy || subCAs.length === 0}
                      className="w-full py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
                    >
                      {t("pki.issueCertificateNow")}
                    </button>
                  </form>
                </div>
              )}

              {pkiSubTab === "eab" && (
                <div className="space-y-4 max-w-3xl">
                  <div className="p-4 rounded-2xl bg-sky-500/10 border border-sky-500/30 text-xs space-y-1.5">
                    <div className="font-bold text-sky-800 dark:text-sky-200">
                      {t("pki.internalAcmeVsPublic")}
                    </div>
                    <p className="text-slate-700 dark:text-slate-300">
                      {t("pki.selectionGuessedDomainName")}
                    </p>
                    <ul className="list-disc pl-5 space-y-0.5 font-mono text-[11px] text-slate-800 dark:text-slate-200">
                      <li>{t("pki.internalCertOwnIssuing")}</li>
                      <li>{t("pki.publicCertLetS")}</li>
                    </ul>
                  </div>
                <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 max-w-2xl">
                  <h3 className="text-base font-bold mb-3">{t("pki.internalAcmeEabGenerator")}</h3>
                  <form onSubmit={handleCreateEAB} className="space-y-3">
                    <select
                      value={eabSubCA}
                      onChange={(e) => setEabSubCA(e.target.value)}
                      required
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                    >
                      <option value="">{t("pki.selectIssuingSubCa")}</option>
                      {subCAs.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.common_name} ({s.slug})
                        </option>
                      ))}
                    </select>
                    <input
                      placeholder={t("pki.descriptionEGSynology")}
                      value={eabDesc}
                      onChange={(e) => setEabDesc(e.target.value)}
                      required
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                    />
                    <input
                      placeholder={t("pki.allowedFqdnsWildcardsE")}
                      value={eabDomains}
                      onChange={(e) => setEabDomains(e.target.value)}
                      required
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                    />
                    <button
                      type="submit"
                      disabled={busy || subCAs.length === 0}
                      className="w-full py-2 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
                    >
                      {t("pki.generateEabToken")}
                    </button>
                  </form>
                  {eabSnippet && (
                    <div className="mt-3 relative">
                      <button
                        onClick={() => {
                          navigator.clipboard.writeText(eabSnippet);
                          pushToast("ok", t("pki.commandsCopiedClipboard"));
                        }}
                        className="absolute top-2 right-2 p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs cursor-pointer"
                      >
                        <Copy className="w-3.5 h-3.5" />
                      </button>
                      <pre className="p-3 rounded-xl bg-slate-950 text-xs text-sky-300 overflow-x-auto">
                        {eabSnippet}
                      </pre>
                    </div>
                  )}
                </div>
                </div>
              )}

              {/* Certificates Table (overview) */}
              {pkiSubTab === "overview" && (
              <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <h3 className="text-base font-bold mb-3">{t("pki.issuedCertificates")} ({certs.length})</h3>
                {certs.length === 0 ? (
                  <p className="text-sm text-slate-400">{t("pki.certificatesIssuedYet")}</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead>
                        <tr className="text-left text-xs text-slate-400 border-b border-slate-800">
                          <th className="py-2">{t("common.name")}</th>
                          <th className="py-2">{t("common.commonName")}</th>
                          <th className="py-2">{t("pki.profile")}</th>
                          <th className="py-2">{t("common.validUntil")}</th>
                          <th className="py-2">{t("common.status")}</th>
                          <th className="py-2">{t("common.action")}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                        {certs.map((c) => (
                          <tr key={c.id}>
                            <td className="py-3 font-medium">{c.name}</td>
                            <td className="py-3 font-mono text-xs text-sky-400">{c.common_name}</td>
                            <td className="py-3 text-xs">{c.profile}</td>
                            <td className="py-3 text-xs">{(c.not_after || "").slice(0, 10)}</td>
                            <td className="py-3">
                              <span
                                className={`px-2 py-0.5 text-xs rounded-full ${
                                  c.status === "revoked"
                                    ? "bg-rose-500/15 text-rose-400"
                                    : "bg-emerald-500/15 text-emerald-400"
                                }`}
                              >
                                {c.status}
                              </span>
                            </td>
                            <td className="py-3">
                              {c.status !== "revoked" && can("revoke_cert") && (
                                <button
                                  onClick={() => handleRevokeCert(c.id)}
                                  className="px-2.5 py-1 rounded-lg bg-rose-500/15 hover:bg-rose-500/30 text-rose-300 text-xs font-semibold cursor-pointer"
                                >
                                  {t("common.revoke")}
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
            </div>
          )}

          {/* ==================== TAB 4: TARGETS, AGENTS & LIVE SCANNER ==================== */}
          {activeTab === "targets" && (
            <TargetsAndAgentsView
              tenantId={selectedTenantId}
             
              certs={certs}
              cas={cas}
              targets={targets}
              onRefresh={async () => {
                await loadTenantScopedData(selectedTenantId, token);
              }}
              onFirewallChange={notifyFirewallChange}
              pushToast={pushToast}
            />
          )}

          {/* ==================== TAB 5: MONITORING, ALERTS & SSO ==================== */}
          {activeTab === "monitoring" && (
            <MonitoringAndSsoView
              tenantId={selectedTenantId}
             
              isSuperAdmin={me.global_role === "GlobalSuperAdmin"}
              tenants={tenants}
              certs={certs}
              onRefresh={async () => {
                await loadTenantScopedData(selectedTenantId, token);
              }}
              onFirewallChange={notifyFirewallChange}
              pushToast={pushToast}
            />
          )}

          {/* ==================== TAB 6: NETZWERK & FIREWALL-MATRIX ==================== */}
          {activeTab === "firewall" && (
            <FirewallMatrixView tenantId={selectedTenantId} pushToast={pushToast} />
          )}

          {/* ==================== TAB 6B: WINDOWS CA & AD AUTO-ENROLLMENT ==================== */}
          {activeTab === "ad_enroll" && (
            <AdEnrollmentView
              tenantId={selectedTenantId}
             
              isSuperAdmin={me.global_role === "GlobalSuperAdmin"}
              cas={cas}
              onFirewallChange={notifyFirewallChange}
              pushToast={pushToast}
            />
          )}

          {/* ==================== TAB 5: ACCOUNT & MFA ==================== */}
          {activeTab === "account" && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <h3 className="text-lg font-bold mb-1 flex items-center gap-2">
                  <KeyRound className="w-4 h-4 text-sky-400" /> {t("account.changePassword")}
                </h3>
                <p className="text-xs text-slate-400 mb-4">
                  {t("account.hashedUsingArgon2id64")}
                </p>
                <form onSubmit={handleChangePassword} className="space-y-3">
                  <input
                    type="password"
                    placeholder={t("account.currentPassword")}
                    value={oldPassword}
                    onChange={(e) => setOldPassword(e.target.value)}
                    required
                    className="w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  />
                  <input
                    type="password"
                    minLength={10}
                    placeholder={t("account.newPasswordMin10")}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    required
                    className="w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  />
                  <button
                    type="submit"
                    disabled={busy}
                    className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
                  >
                    {t("account.savePassword")}
                  </button>
                </form>
              </div>

              <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <h3 className="text-lg font-bold mb-1">{t("account.twoFactorAuthenticationTotp")}</h3>
                <p className="text-xs text-slate-400 mb-4">
                  {t("account.currentStatus")}{" "}
                  <strong className={me.totp_enabled ? "text-emerald-400" : "text-amber-400"}>
                    {me.totp_enabled ? t("account.enabledRfc6238") : t("account.enabledYet")}
                  </strong>
                </p>

                {!mfaQRDataUrl ? (
                  <button
                    onClick={handleStartMFASetup}
                    disabled={busy}
                    className="py-2.5 px-4 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold cursor-pointer"
                  >
                    {me.totp_enabled ? t("account.configureNewTotpDevice") : t("account.generateTotpQrCode")}
                  </button>
                ) : (
                  <form onSubmit={handleConfirmMFA} className="space-y-4">
                    <div className="flex items-center gap-4">
                      <img src={mfaQRDataUrl} alt={t("account.totpQrCode")} className="w-36 h-36 rounded-xl bg-white p-2" />
                      <div className="text-xs space-y-2">
                        <p className="text-slate-300">
                          {t("account.scanQrCodeBitwarden")}
                        </p>
                        <code className="block p-2 rounded bg-slate-950 text-sky-300 break-all">{mfaSecret}</code>
                      </div>
                    </div>
                    <div className="flex gap-3">
                      <input
                        value={mfaCode}
                        onChange={(e) => setMfaCode(e.target.value)}
                        maxLength={6}
                        placeholder={t("account.n6DigitCode")}
                        required
                        className="flex-1 px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm tracking-widest"
                      />
                      <button
                        type="submit"
                        disabled={busy}
                        className="px-5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold cursor-pointer"
                      >
                        {t("account.enableMfa")}
                      </button>
                    </div>
                  </form>
                )}
              </div>
            </div>
          )}

          {/* ==================== TAB 6: SYSTEM, DB ENCRYPTION & AUDIT ==================== */}
          {activeTab === "users" && (
            <UsersAndRbacView
             
              isSuperAdmin={Boolean(sys?.is_superadmin)}
              currentUserId={me.id}
              tenants={tenants}
              pushToast={pushToast}
            />
          )}

          {activeTab === "system" && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h2 className="text-lg font-bold">{t("system.systemEndpointsAudit")}</h2>
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    {t("system.centralManagement5Listener")}
                  </p>
                </div>
                <SubTabBar
                  activeId={sysSubTab}
                  onChange={setSysSubTab}
                  tabs={[
                    {
                      id: "endpoints",
                      label: `1. ${t("system.endpointsParameters")}`,
                      icon: <Network className="w-3.5 h-3.5" />,
                    },
                    {
                      id: "security",
                      label: `2. ${t("system.securityScheduler")}`,
                      icon: <Lock className="w-3.5 h-3.5" />,
                    },
                    {
                      id: "audit",
                      label: `3. ${t("system.auditLog")}`,
                      count: audits.length,
                      icon: <Database className="w-3.5 h-3.5" />,
                    },
                  ]}
                />
              </div>

              {/* SUB-TAB 2: SICHERHEIT & SCHEDULER */}
              {sysSubTab === "security" && schedStatus && (
                <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
                  <div className="space-y-1">
                    <h3 className="text-base font-bold flex items-center gap-2">
                      <Clock className="w-4 h-4 text-sky-500" />
                      {t("system.automatedBackgroundScheduler")}
                      <span className="px-2 py-0.5 rounded-full text-[11px] bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
                        {t("system.everyMin", { interval_minutes: schedStatus.interval_minutes })}
                      </span>
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      {t("system.automaticallyRunsLiveTls")}
                    </p>
                    <div className="text-xs font-mono text-slate-600 dark:text-slate-300 pt-1">
                      {t("system.runs")} {schedStatus.run_count} {t("system.probes")} {schedStatus.last_probes_count} {t("system.renewals")} {schedStatus.last_renewed_count} · CRLs: {schedStatus.last_crls_count}
                      {schedStatus.last_run_at ? ` · ${t("system.lastRun")} ${schedStatus.last_run_at.slice(0, 19).replace("T", " ")} UTC` : ""}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={handleRunSchedulerNow}
                    disabled={busy || !sys?.is_superadmin}
                    className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer"
                  >
                    {t("system.runSchedulerNow")}
                  </button>
                </div>
              )}

              {/* SUB-TAB 1: ZUGANGSPUNKTE, IP-ACLs & PARAMETER */}
              {sysSubTab === "endpoints" && sysSettings && (
                <form
                  onSubmit={handleSaveSystemSettings}
                  className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h3 className="text-lg font-bold">
                        {t("system.modularPkiFeaturesEndpoints")}
                      </h3>
                      <p className="text-xs text-slate-500 dark:text-slate-400">
                        {t("system.togglePkiModulesGlobally")}
                      </p>
                    </div>
                    {restartPending && (
                      <span className="px-3 py-1 rounded-full text-xs font-semibold bg-amber-100 text-amber-900 dark:bg-amber-500/20 dark:text-amber-200 border border-amber-400/50">
                        {t("system.portChangeServerRestart")}
                      </span>
                    )}
                  </div>

                  {/* Kombinierte Module, Zugangspunkte & IP-ACLs */}
                  <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 overflow-hidden">
                    <div className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="text-xs font-bold text-slate-800 dark:text-slate-200">
                          {t("system.modulesEndpointsIpAccess")}
                        </div>
                        <div className="text-[11px] text-slate-500">
                          {t("system.toggleModulesCentrallyReflected")}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => {
                          const def = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128";
                          setSysSettings({
                            ...sysSettings,
                            admin_ip_allowlist_csv: def,
                            acme_ip_allowlist_csv: def,
                            win_ca_ip_allowlist_csv: def,
                            agent_ip_allowlist_csv: def,
                            crl_ip_allowlist_csv: def,
                          });
                        }}
                        className="px-2.5 py-1 rounded-lg bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 text-[11px] font-semibold cursor-pointer"
                      >
                        {t("system.resetRfc1918Loopback")}
                      </button>
                    </div>
                    <div className="divide-y divide-slate-200 dark:divide-slate-800">
                      {/* 1. Admin Web-UI */}
                      <div className="px-4 py-2.5 grid grid-cols-1 lg:grid-cols-12 gap-2.5 items-center">
                        <div className="lg:col-span-3">
                          <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">{t("system.adminWebUi")}</div>
                          <div className="text-[11px] text-slate-500">{t("system.adminUiRestApi")}</div>
                        </div>
                        <div className="lg:col-span-2">
                          <span className="inline-flex px-2 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">{t("system.coreActive")}</span>
                        </div>
                        <div className="lg:col-span-2">
                          <input
                            value={sysSettings.admin_listen_addr}
                            onChange={(e) => setSysSettings({ ...sysSettings, admin_listen_addr: e.target.value })}
                            placeholder=":8443"
                            aria-label={t("system.adminWebUiPort")}
                            className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                          />
                        </div>
                        <div className="lg:col-span-5">
                          <input
                            value={sysSettings.admin_ip_allowlist_csv || ""}
                            onChange={(e) => setSysSettings({ ...sysSettings, admin_ip_allowlist_csv: e.target.value })}
                            placeholder="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128"
                            aria-label={t("system.adminWebUiIp")}
                            className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                          />
                        </div>
                      </div>

                      {/* 2. ACME Enrollment (Public & Intern) */}
                      <div className="px-4 py-2.5 grid grid-cols-1 lg:grid-cols-12 gap-2.5 items-center">
                        <div className="lg:col-span-3">
                          <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">{t("system.acmeEnrollment")}</div>
                          <div className="text-[11px] text-slate-500">{t("system.internalPublicProxyExchange")}</div>
                        </div>
                        <div className="lg:col-span-2 flex flex-col gap-1 text-[11px]">
                          <label className="inline-flex items-center gap-1.5 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={sysSettings.public_acme_enabled}
                              onChange={(e) => setSysSettings({ ...sysSettings, public_acme_enabled: e.target.checked })}
                            />
                            <span>{t("system.publicAcme")}</span>
                          </label>
                          <label className="inline-flex items-center gap-1.5 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={sysSettings.internal_pki_enabled}
                              onChange={(e) => setSysSettings({ ...sysSettings, internal_pki_enabled: e.target.checked })}
                            />
                            <span>{t("system.internalPki")}</span>
                          </label>
                        </div>
                        <div className="lg:col-span-2">
                          <input
                            value={sysSettings.enroll_listen_addr}
                            onChange={(e) => setSysSettings({ ...sysSettings, enroll_listen_addr: e.target.value })}
                            placeholder=":8444"
                            aria-label={t("system.acmeEnrollmentPort")}
                            className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                          />
                        </div>
                        <div className="lg:col-span-5">
                          <input
                            value={sysSettings.acme_ip_allowlist_csv || ""}
                            onChange={(e) => setSysSettings({ ...sysSettings, acme_ip_allowlist_csv: e.target.value })}
                            placeholder="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128"
                            aria-label={t("system.acmeEnrollmentIpAcl")}
                            className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                          />
                        </div>
                      </div>

                      {/* 3. Windows CA (XCEP/WSTEP) */}
                      <div className="px-4 py-2.5 grid grid-cols-1 lg:grid-cols-12 gap-2.5 items-center">
                        <div className="lg:col-span-3">
                          <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">{t("system.windowsCaXcepWstep")}</div>
                          <div className="text-[11px] text-slate-500">{t("system.adAutoEnrollmentGpo")}</div>
                        </div>
                        <div className="lg:col-span-2 text-[11px]">
                          <label className="inline-flex items-center gap-1.5 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={sysSettings.win_ca_enabled}
                              onChange={(e) => setSysSettings({ ...sysSettings, win_ca_enabled: e.target.checked })}
                            />
                            <span>{sysSettings.win_ca_enabled ? t("common.enabled") : t("system.disabled")}</span>
                          </label>
                        </div>
                        <div className="lg:col-span-2">
                          <input
                            value={sysSettings.win_ca_listen_addr}
                            onChange={(e) => setSysSettings({ ...sysSettings, win_ca_listen_addr: e.target.value })}
                            placeholder=":8445"
                            aria-label={t("system.windowsCaPort")}
                            className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                          />
                        </div>
                        <div className="lg:col-span-5">
                          <input
                            value={sysSettings.win_ca_ip_allowlist_csv || ""}
                            onChange={(e) => setSysSettings({ ...sysSettings, win_ca_ip_allowlist_csv: e.target.value })}
                            placeholder="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128"
                            aria-label={t("system.windowsCaIpAcl")}
                            className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                          />
                        </div>
                      </div>

                      {/* 4. Agent & Site-Relay */}
                      <div className="px-4 py-2.5 grid grid-cols-1 lg:grid-cols-12 gap-2.5 items-center">
                        <div className="lg:col-span-3">
                          <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">{t("system.agentSiteRelay")}</div>
                          <div className="text-[11px] text-slate-500">{t("system.outboundMtlsPolling")}</div>
                        </div>
                        <div className="lg:col-span-2">
                          <span className="inline-flex px-2 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">{t("system.coreActive")}</span>
                        </div>
                        <div className="lg:col-span-2">
                          <input
                            value={sysSettings.agent_listen_addr || ":8446"}
                            onChange={(e) => setSysSettings({ ...sysSettings, agent_listen_addr: e.target.value })}
                            placeholder=":8446"
                            aria-label={t("system.agentSiteRelayPort")}
                            className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                          />
                        </div>
                        <div className="lg:col-span-5">
                          <input
                            value={sysSettings.agent_ip_allowlist_csv || ""}
                            onChange={(e) => setSysSettings({ ...sysSettings, agent_ip_allowlist_csv: e.target.value })}
                            placeholder="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128"
                            aria-label={t("system.agentSiteRelayIp")}
                            className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                          />
                        </div>
                      </div>

                      {/* 5. CRL / OCSP HTTP */}
                      <div className="px-4 py-2.5 grid grid-cols-1 lg:grid-cols-12 gap-2.5 items-center">
                        <div className="lg:col-span-3">
                          <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">{t("system.crlOcspHttp")}</div>
                          <div className="text-[11px] text-slate-500">{t("system.publicRevocationOcsp")}</div>
                        </div>
                        <div className="lg:col-span-2">
                          <span className={`inline-flex px-2 py-0.5 rounded-full text-[10px] font-semibold ${sysSettings.internal_pki_enabled ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300" : "bg-slate-200 dark:bg-slate-800 text-slate-500"}`}>
                            {sysSettings.internal_pki_enabled ? t("system.viaInternalPki") : t("system.offPkiOff")}
                          </span>
                        </div>
                        <div className="lg:col-span-2">
                          <input
                            value={sysSettings.crl_listen_addr}
                            onChange={(e) => setSysSettings({ ...sysSettings, crl_listen_addr: e.target.value })}
                            placeholder=":8080"
                            aria-label={t("system.crlOcspHttpPort")}
                            className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                          />
                        </div>
                        <div className="lg:col-span-5">
                          <input
                            value={sysSettings.crl_ip_allowlist_csv || ""}
                            onChange={(e) => setSysSettings({ ...sysSettings, crl_ip_allowlist_csv: e.target.value })}
                            placeholder="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128"
                            aria-label={t("system.crlOcspHttpIp")}
                            className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                          />
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Betriebsparameter */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                    <div className="sm:col-span-2">
                      <label className="block text-xs font-medium mb-1">{t("system.baseDomainFqdn")}</label>
                      <input
                        value={sysSettings.base_domain}
                        onChange={(e) => setSysSettings({ ...sysSettings, base_domain: e.target.value })}
                        placeholder="pki.example.com"
                        className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                      />
                    </div>
                    <div className="sm:col-span-2">
                      <label className="block text-xs font-medium mb-1">
                        {t("system.publicCrlOcspBase")}
                      </label>
                      <input
                        value={sysSettings.public_crl_base_url}
                        onChange={(e) => setSysSettings({ ...sysSettings, public_crl_base_url: e.target.value })}
                        placeholder="http://pki.example.com:8080, http://crl2.example.com:8080"
                        className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                      />
                      {sysSettings.public_crl_base_url !== initialCRLBaseURL && (
                        <div className="mt-2 p-2.5 rounded-xl bg-amber-500/15 border border-amber-500/40 text-xs text-amber-800 dark:text-amber-200">
                          {t("system.warningAlreadyIssuedCertificates")}
                        </div>
                      )}
                    </div>
                    <div>
                      <label className="block text-xs font-medium mb-1">{t("system.rateLimitReqS")}</label>
                      <input
                        type="number"
                        min={1}
                        value={sysSettings.rate_limit_rps}
                        onChange={(e) => setSysSettings({ ...sysSettings, rate_limit_rps: Number(e.target.value) })}
                        className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium mb-1">{t("system.maxFailedLogins")}</label>
                      <input
                        type="number"
                        min={3}
                        value={sysSettings.bruteforce_max_attempts}
                        onChange={(e) => setSysSettings({ ...sysSettings, bruteforce_max_attempts: Number(e.target.value) })}
                        className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium mb-1">{t("system.lockoutDurationMin")}</label>
                      <input
                        type="number"
                        min={1}
                        value={sysSettings.bruteforce_lockout_minutes}
                        onChange={(e) => setSysSettings({ ...sysSettings, bruteforce_lockout_minutes: Number(e.target.value) })}
                        className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium mb-1">{t("system.backupRetentionDays")}</label>
                      <input
                        type="number"
                        min={1}
                        value={sysSettings.backup_retention_days}
                        onChange={(e) => setSysSettings({ ...sysSettings, backup_retention_days: Number(e.target.value) })}
                        className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                    </div>
                  </div>

                  <div className="flex justify-end">
                    <button
                      type="submit"
                      disabled={busy || !sys?.is_superadmin}
                      className="px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
                    >
                      {t("system.saveModulesParameters")}
                    </button>
                  </div>
                </form>
              )}

              {sysSubTab === "security" && (
              <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-6">
                <div className="max-w-2xl space-y-1.5">
                  <div className="flex items-center gap-2.5">
                    {sys?.db_encryption_enabled ? (
                      <Lock className="w-5 h-5 text-sky-400" />
                    ) : (
                      <Unlock className="w-5 h-5 text-amber-400" />
                    )}
                    <h3 className="text-lg font-bold">
                      {t("system.postgresqlFieldEncryption")}{" "}
                      {sys?.db_encryption_enabled ? t("system.aes256GcmEnvelope") : t("system.offPlaintextDb")}
                    </h3>
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    {t("system.controlsWhetherPrivateKeys")}
                  </p>
                </div>

                <div className="flex gap-3">
                  <button
                    onClick={() => handleToggleEncryption(true)}
                    disabled={busy || sys?.db_encryption_enabled === true}
                    className="px-4 py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
                  >
                    {t("system.enableEncryptionAes256")}
                  </button>
                  <button
                    onClick={() => handleToggleEncryption(false)}
                    disabled={busy || sys?.db_encryption_enabled === false}
                    className="px-4 py-2.5 rounded-xl bg-amber-600 hover:bg-amber-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
                  >
                    {t("system.disableEncryptionPlaintext")}
                  </button>
                </div>
              </div>
              )}

              {sysSubTab === "audit" && (
              <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <h3 className="text-lg font-bold">{t("system.tamperEvidentSha256")}</h3>
                    {auditResult && (
                      <p className="text-xs text-emerald-400 mt-1">
                        ✅ {t("system.cryptographicVerificationSucceeded")} {auditResult.verified_entries} {t("system.chainedEntriesVerified")}
                      </p>
                    )}
                  </div>
                  <button
                    onClick={handleVerifyAudit}
                    disabled={busy}
                    className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold cursor-pointer"
                  >
                    {t("system.verifyHashChain")}
                  </button>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="text-left text-slate-400 border-b border-slate-800">
                        <th className="py-2">Seq</th>
                        <th className="py-2">{t("system.timestampUtc")}</th>
                        <th className="py-2">{t("system.actor")}</th>
                        <th className="py-2">{t("common.action")}</th>
                        <th className="py-2">{t("system.resource")}</th>
                        <th className="py-2">SHA-256 Entry-Hash</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {audits.map((a) => (
                        <tr key={a.seq}>
                          <td className="py-2.5 font-mono text-sky-400">#{a.seq}</td>
                          <td className="py-2.5">{(a.occurred_at || "").slice(0, 19).replace("T", " ")}</td>
                          <td className="py-2.5 font-medium">{a.actor}</td>
                          <td className="py-2.5 font-mono">{a.action}</td>
                          <td className="py-2.5">
                            {a.resource_type}:{a.resource_id.slice(0, 10)}
                          </td>
                          <td className="py-2.5 font-mono text-slate-500">{a.entry_hash.slice(0, 20)}…</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
              )}
            </div>
          )}
        </main>
      </div>
      <HelpAndChangelogModal open={helpOpen} onClose={() => setHelpOpen(false)} />
      <QuickstartModal
        open={quickstartOpen}
       
        mfaEnabled={me.totp_enabled}
        casCount={cas.length}
        certsCount={certs.length}
        targetsCount={targets.length}
        onNavigate={(tab) => setActiveTab(tab)}
        onClose={(markDone) => {
          if (markDone) localStorage.setItem("autocert_quickstart_done", "1");
          setQuickstartOpen(false);
        }}
      />
      {rootBackupCard && (
        <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-2xl rounded-2xl bg-white dark:bg-slate-900 border border-amber-500/50 shadow-2xl p-6 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-lg font-bold text-amber-600 dark:text-amber-400">
                  {t("app.rootCaEmergencyBackup")}
                </h3>
                <p className="text-xs text-slate-600 dark:text-slate-300 mt-1">
                  {t("app.storeTheseRootCa")}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setRootBackupCard(null)}
                className="px-2.5 py-1 rounded-lg text-xs font-semibold bg-slate-200 dark:bg-slate-800 cursor-pointer"
              >
                ✕
              </button>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs bg-slate-50 dark:bg-slate-950 p-3.5 rounded-xl border border-slate-200 dark:border-slate-800">
              <div><span className="text-slate-500">ID:</span> <code className="font-mono">{rootBackupCard.id}</code></div>
              <div><span className="text-slate-500">Slug:</span> <code className="font-mono">{rootBackupCard.slug}</code></div>
              <div><span className="text-slate-500">{t("app.commonName")}</span> <strong>{rootBackupCard.commonName}</strong></div>
              <div><span className="text-slate-500">{t("app.algorithm")}</span> <code className="font-mono">{rootBackupCard.keyAlg}</code></div>
              <div className="sm:col-span-2 flex items-center justify-between gap-2 pt-1 border-t border-slate-200 dark:border-slate-800">
                <span>
                  <span className="text-slate-500">{t("app.rootPassphrase")} </span>
                  <code className="font-mono font-semibold">{showRootPass ? rootBackupCard.passphrase : "••••••••••••••••"}</code>
                </span>
                <button
                  type="button"
                  onClick={() => setShowRootPass((v) => !v)}
                  className="px-2 py-1 rounded-md bg-slate-200 dark:bg-slate-800 text-[11px] font-semibold cursor-pointer"
                >
                  {showRootPass ? t("app.hide") : t("app.show")}
                </button>
              </div>
            </div>
            {rootBackupCard.certPem && (
              <div>
                <div className="text-xs font-semibold mb-1">{t("app.rootCertificatePem")}</div>
                <pre className="p-3 rounded-xl bg-slate-950 text-[11px] text-emerald-300 overflow-x-auto max-h-40">
                  {rootBackupCard.certPem}
                </pre>
              </div>
            )}
            <div className="flex flex-wrap justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => {
                  const text = `AutoCert Root-CA Backup\nID: ${rootBackupCard.id}\nSlug: ${rootBackupCard.slug}\nCN: ${rootBackupCard.commonName}\nOrg: ${rootBackupCard.org}\nAlgorithm: ${rootBackupCard.keyAlg}\nPassphrase: ${rootBackupCard.passphrase}\n\n${rootBackupCard.certPem}`;
                  navigator.clipboard.writeText(text);
                  pushToast("ok", t("app.rootCaBackupData"));
                }}
                className="px-3.5 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer"
              >
                {t("app.copyClipboard")}
              </button>
              <button
                type="button"
                onClick={() => window.print()}
                className="px-3.5 py-2 rounded-xl bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold cursor-pointer"
              >
                {t("app.printPdf")}
              </button>
              <button
                type="button"
                onClick={() => setRootBackupCard(null)}
                className="px-3.5 py-2 rounded-xl bg-slate-200 dark:bg-slate-800 text-xs font-semibold cursor-pointer"
              >
                {t("app.understoodClose")}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
