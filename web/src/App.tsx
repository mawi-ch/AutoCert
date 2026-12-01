import React, { useEffect, useState, useCallback } from "react";
import QRCode from "qrcode";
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
} from "lucide-react";
import PublicACMEView from "./PublicACMEView";
import VaultAndCRLView from "./VaultAndCRLView";
import { TargetsAndAgentsView } from "./TargetsAndAgentsView";
import { MonitoringAndSSOView } from "./MonitoringAndSSOView";
import { FirewallMatrixView } from "./FirewallMatrixView";
import { ADAutoEnrollmentView } from "./ADAutoEnrollmentView";
import { HelpAndChangelogModal } from "./HelpAndChangelogModal";
import {
  apiRequest,
  asArray,
  previewSlug,
  setOnUnauthorized,
  type Tenant,
  type UserMe,
  type SystemInfo,
  type CAItem,
  type CertItem,
  type TargetItem,
  type AuditEntry,
  type MonitoringSummary,
} from "./api";

type TabKey = "dashboard" | "tenants" | "public_acme" | "pki" | "ad_enroll" | "vault" | "targets" | "monitoring" | "firewall" | "account" | "system";

interface ToastMsg {
  id: number;
  kind: "ok" | "err";
  text: string;
}

export default function App() {
  const [token, setToken] = useState<string>(() => sessionStorage.getItem("autocert_token") || "");
  const [me, setMe] = useState<UserMe | null>(null);
  const [sys, setSys] = useState<SystemInfo | null>(null);
  const [dark, setDark] = useState<boolean>(() => {
    const saved = localStorage.getItem("autocert_theme");
    return saved ? saved === "dark" : true;
  });
  const [lang, setLang] = useState<"de" | "en">(() =>
    localStorage.getItem("autocert_lang") === "en" ? "en" : "de"
  );
  const t = (de: string, en: string) => (lang === "de" ? de : en);
  const [activeTab, setActiveTab] = useState<TabKey>("dashboard");
  const [helpOpen, setHelpOpen] = useState<boolean>(false);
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
  const [rcaAlg, setRcaAlg] = useState("ECDSA-P384");
  const [rcaPass, setRcaPass] = useState("");

  const [scaParent, setScaParent] = useState("");
  const [scaPass, setScaPass] = useState("");
  const [scaSlug, setScaSlug] = useState("");
  const [scaCN, setScaCN] = useState("");
  const [generatedCSR, setGeneratedCSR] = useState("");

  const [certName, setCertName] = useState("");
  const [certSubCA, setCertSubCA] = useState("");
  const [certProfile, setCertProfile] = useState("tls_server");
  const [certCN, setCertCN] = useState("");
  const [certSANs, setCertSANs] = useState("");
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

  // Audit Verification
  const [auditResult, setAuditResult] = useState<{ valid: boolean; verified_entries: number } | null>(null);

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
    localStorage.setItem("autocert_lang", lang);
  }, [lang]);

  useEffect(() => {
    setOnUnauthorized(() => {
      sessionStorage.removeItem("autocert_token");
      setToken("");
      setMe(null);
      setLoginError("Deine Sitzung ist abgelaufen. Bitte melde dich erneut an.");
    });
  }, []);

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
        setCerts(asArray(certList));
        setTargets(asArray(tgList));
        setAudits(asArray(auList));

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
        const [meResp, sysResp, tenantList] = await Promise.all([
          apiRequest<UserMe>("/api/v1/auth/me", { token: tok }),
          apiRequest<SystemInfo>("/api/v1/system/info", { token: tok }),
          apiRequest<Tenant[]>("/api/v1/tenants", { token: tok }),
        ]);
        setMe(meResp);
        setSys(sysResp);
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
      pushToast("ok", "Erfolgreich an AutoCert angemeldet.");
    } catch (err) {
      setLoginError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function handleLogout() {
    sessionStorage.clear();
    setToken("");
    setMe(null);
  }

  async function handleSelectTenant(newTid: string) {
    setSelectedTenantId(newTid);
    sessionStorage.setItem("autocert_tenant", newTid);
    await loadTenantScopedData(newTid, token);
    pushToast("ok", "Mandanten-Kontext gewechselt.");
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
      pushToast("ok", `Mandant "${created.name}" (${created.slug}) erfolgreich in PostgreSQL angelegt!`);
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

  async function handleCreateRootCA(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await apiRequest("/api/v1/pki/root-ca", {
        method: "POST",
        body: {
          slug: previewSlug(rcaSlug || rcaCN),
          common_name: rcaCN,
          organization: rcaOrg,
          key_algorithm: rcaAlg,
          root_passphrase: rcaPass,
          validity_years: 15,
        },
      });
      setRcaSlug("");
      setRcaCN("");
      setRcaPass("");
      pushToast("ok", "Root-CA erstellt & Offline-at-Rest versiegelt.");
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
      const out = await apiRequest<CAItem>("/api/v1/pki/sub-ca", {
        method: "POST",
        body: {
          root_ca_id: scaParent,
          root_passphrase: scaPass,
          slug: previewSlug(scaSlug || scaCN),
          common_name: scaCN,
          organization: "AutoCert PKI",
          key_algorithm: "ECDSA-P256",
          validity_years: 5,
        },
      });
      setScaPass("");
      setScaSlug("");
      setScaCN("");
      if (out.csr_pem) {
        setGeneratedCSR(out.csr_pem);
        pushToast("ok", "Externer Sub-CA CSR generiert (bereit für AD CS / Root-CA).");
      } else {
        pushToast("ok", `Issuing Sub-CA "${out.common_name}" aktiv in Betrieb genommen.`);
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
      const sans = certSANs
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
          san_dns: sans,
          key_algorithm: "ECDSA-P256",
          validity_days: Number(certDays) || 90,
        },
      });
      setCertName("");
      setCertCN("");
      setCertSANs("");
      pushToast("ok", "Zertifikat erfolgreich signiert und gespeichert.");
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeCert(certId: string) {
    setBusy(true);
    try {
      await apiRequest(`/api/v1/certificates/${certId}/revoke`, {
        method: "POST",
        body: { reason: 1 },
      });
      pushToast("ok", "Zertifikat widerrufen & CRL/OCSP sofort aktualisiert.");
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
      pushToast("ok", "ACME EAB-Provisioner-Token erstellt.");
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
      pushToast("ok", `Live-TLS-Prüfung für ${probeHost}:${probePort} abgeschlossen.`);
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
      await apiRequest("/api/v1/auth/change-password", {
        method: "POST",
        body: { current_password: oldPassword, new_password: newPassword },
      });
      setOldPassword("");
      setNewPassword("");
      pushToast("ok", "Passwort erfolgreich mit Argon2id aktualisiert.");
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
      await apiRequest("/api/v1/auth/mfa/enable", {
        method: "POST",
        body: { secret: mfaSecret, code: mfaCode },
      });
      setMfaSecret("");
      setMfaQRDataUrl("");
      setMfaCode("");
      pushToast("ok", "TOTP-Zwei-Faktor-Authentifizierung ist jetzt aktiv!");
      await bootstrapSession(token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleEncryption(nextEnabled: boolean) {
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
          ? `PostgreSQL-Feldverschlüsselung EINGESCHALTET (${out.migrated_secrets} Objekte nach AES-256-GCM migriert).`
          : `PostgreSQL-Feldverschlüsselung AUSGESCHALTET (${out.migrated_secrets} Objekte in lesbaren Klartext migriert).`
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
      pushToast("ok", `SHA-256 Hashkette geprüft (${out.verified_entries} Einträge gültig).`);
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
                <p className="text-xs text-slate-400">{t("Enterprise PKI & ACME-Automatisierung", "Enterprise PKI & ACME Automation")}</p>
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
                v0.9.0-alpha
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
              <label className="block text-xs font-medium text-slate-300 mb-1.5">{t("Benutzername / UPN", "Username / UPN")}</label>
              <input
                value={loginUser}
                onChange={(e) => setLoginUser(e.target.value)}
                required
                autoFocus
                className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-sm text-white focus:outline-none focus:border-sky-500"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">{t("Passwort", "Password")}</label>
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
                {t("Authenticator / TOTP-Code", "Authenticator / TOTP Code")}{" "}
                <span className="text-slate-500">{t("(falls aktiviert)", "(if enabled)")}</span>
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
              {busy ? t("Prüfe Anmeldung...", "Signing in...") : t("Sicher anmelden", "Sign In Securely")}
            </button>
          </form>

          <div className="mt-6 pt-5 border-t border-slate-800/80 flex items-center justify-between text-xs text-slate-400">
            <span>4-Port Isolated Listener (:8443)</span>
            <span>PostgreSQL 17 RLS Ready</span>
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
      title: lang === "de" ? "Übersicht" : "Overview",
      items: [
        { id: "dashboard", label: lang === "de" ? "Dashboard & Status" : "Dashboard & Status", icon: <LayoutDashboard className="w-4 h-4" /> },
      ],
    },
    {
      title: lang === "de" ? "Zertifikate & PKI" : "Certificates & PKI",
      items: [
        { id: "public_acme", label: lang === "de" ? "Öffentl. SSL & DNS-01" : "Public SSL & DNS-01", icon: <Globe className="w-4 h-4" />, badge: "DNS-01" },
        { id: "pki", label: lang === "de" ? "Interne CA & Zertifikate" : "Internal CA & Certs", icon: <Award className="w-4 h-4" />, badge: String(cas.length) },
        { id: "ad_enroll", label: lang === "de" ? "Windows AD Auto-Enroll" : "Windows AD Auto-Enroll", icon: <Laptop className="w-4 h-4" />, badge: ":8445" },
        { id: "vault", label: lang === "de" ? "Zertifikatsspeicher (.pfx) & Sperrlisten" : "Cert Vault (.pfx) & CRL", icon: <FileKey2 className="w-4 h-4" />, badge: String(certs.length) },
      ],
    },
    {
      title: lang === "de" ? "Infrastruktur & Netz" : "Infrastructure & Net",
      items: [
        { id: "targets", label: lang === "de" ? "Server-Rollout & Agenten" : "Targets & Agents", icon: <ServerCog className="w-4 h-4" /> },
        { id: "monitoring", label: lang === "de" ? "Überwachung, Alarme & Login (SSO)" : "Monitoring, Alerts & SSO", icon: <Activity className="w-4 h-4" /> },
        {
          id: "firewall",
          label: lang === "de" ? "Firewall-Regeln & Schema" : "Firewall Rules & Map",
          icon: <Network className="w-4 h-4" />,
          badge: fwHint ? (lang === "de" ? "! Prüfen" : "! Review") : undefined,
          alert: Boolean(fwHint),
        },
      ],
    },
    {
      title: "System",
      items: [
        { id: "tenants", label: lang === "de" ? "Mandanten (Kunden)" : "Tenants (Customers)", icon: <Building2 className="w-4 h-4" />, badge: String(tenants.length) },
        { id: "account", label: lang === "de" ? "Mein Konto & MFA" : "My Account & MFA", icon: <UserCheck className="w-4 h-4" />, badge: me.totp_enabled ? "MFA" : undefined },
        { id: "system", label: lang === "de" ? "System, Module & Audit" : "System, Modules & Audit", icon: <Database className="w-4 h-4" /> },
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
                <div className="text-[11px] text-slate-500 dark:text-slate-400">Zero-Inbound PKI Suite</div>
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
                        <span className="flex items-center gap-2.5">
                          {item.icon}
                          {item.label}
                        </span>
                        {item.badge && (
                          <span
                            className={`px-2 py-0.5 text-[11px] rounded-full font-semibold ${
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
            <span>{t("Systemstatus", "System Status")}</span>
          </div>
          <p className="text-slate-700 dark:text-slate-300 leading-relaxed">
            {t("Aktive Version:", "Active Version:")} <strong>{sys?.version || "0.9.0-alpha"}</strong>
            <br />
            {t("4-Port-Isolation aktiv · Zero-Inbound", "4-Port Isolation Active · Zero-Inbound")}
          </p>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Topbar */}
        <header className="h-16 border-b border-slate-200 dark:border-slate-800/80 bg-white/80 dark:bg-slate-900/60 backdrop-blur-md px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              {t("Mandant:", "Tenant:")}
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

            {sys?.postgres_connected && (
              <span className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-emerald-500/15 text-emerald-600 dark:text-emerald-300 border border-emerald-500/30">
                <Database className="w-3.5 h-3.5" /> PostgreSQL 17
              </span>
            )}

            {sys?.db_encryption_enabled ? (
              <span className="hidden lg:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-sky-500/15 text-sky-600 dark:text-sky-300 border border-sky-500/30">
                <Lock className="w-3.5 h-3.5" /> DB: AES-256-GCM
              </span>
            ) : (
              <span className="hidden lg:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-amber-100 text-amber-900 dark:bg-amber-500/25 dark:text-amber-200 border border-amber-400/50">
                <Unlock className="w-3.5 h-3.5" /> DB: Klartext (v=0)
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => setHelpOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300 text-xs font-semibold hover:bg-sky-500/20 cursor-pointer"
            >
              <HelpCircle className="w-3.5 h-3.5" /> {t("Hilfe & Changelog", "Help & Changelog")}
            </button>
            <button
              onClick={() => loadTenantScopedData(selectedTenantId, token)}
              title="Daten aktualisieren"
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
              <LogOut className="w-3.5 h-3.5" /> Logout
            </button>
          </div>
        </header>

        {/* Firewall-Änderungshinweis (Bestätigung erforderlich) */}
        {fwHint && (
          <div className="mx-6 mt-4 p-3.5 rounded-xl bg-amber-100 dark:bg-amber-950/70 border-2 border-amber-500 text-slate-900 dark:text-amber-100 flex flex-wrap items-center justify-between gap-3 text-xs shadow-sm">
            <div className="flex items-center gap-2.5">
              <Network className="w-4 h-4 text-amber-700 dark:text-amber-300 shrink-0" />
              <span>
                <strong>{t("Firewall-Matrix prüfen:", "Firewall Matrix Review Required:")}</strong>{" "}
                {t(
                  `Systemänderung (${fwHint}) – bitte neue oder geänderte Firewall-Regeln prüfen und bestätigen.`,
                  `System change (${fwHint}) – please review and acknowledge new or updated firewall rules.`
                )}
              </span>
            </div>
            <div className="flex items-center gap-2">
              {activeTab !== "firewall" && (
                <button
                  onClick={() => setActiveTab("firewall")}
                  className="px-3 py-1.5 rounded-lg bg-slate-900 dark:bg-slate-800 hover:bg-slate-800 text-white font-semibold cursor-pointer"
                >
                  {t("Zur Firewall-Matrix", "Open Firewall Matrix")}
                </button>
              )}
              <button
                onClick={acknowledgeFirewallHint}
                className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white font-semibold cursor-pointer"
              >
                {t("Verstanden & Bestätigen", "Acknowledge")}
              </button>
            </div>
          </div>
        )}

        {/* Page Content */}
        <main className="p-6 max-w-7xl w-full mx-auto space-y-6">
          {/* ==================== TAB 1: DASHBOARD ==================== */}
          {activeTab === "public_acme" && (
            <PublicACMEView
              tenantId={selectedTenantId}
              lang={lang}
              onChanged={() => {
                notifyFirewallChange(t("Public ACME / DNS-01", "Public ACME / DNS-01"));
                return loadTenantScopedData(selectedTenantId, token);
              }}
              pushToast={pushToast}
            />
          )}

          {activeTab === "vault" && (
            <VaultAndCRLView
              tenantId={selectedTenantId}
              lang={lang}
              cas={cas}
              certs={certs}
              onChanged={() => {
                notifyFirewallChange(t("Tresor / CRL-Publisher", "Vault / CRL Publisher"));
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
                    {activeTenant ? activeTenant.name : "Systemübersicht"}
                  </h2>
                  <p className="text-sm text-slate-500 dark:text-slate-400">
                    {t("Aktiver Mandant:", "Active Tenant:")} <code className="text-sky-500">{activeTenant?.slug}</code> ·{" "}
                    {t("Kontakt:", "Contact:")} {activeTenant?.contact_email}
                  </p>
                </div>
                <div className="flex gap-2.5">
                  <button
                    onClick={() => setActiveTab("tenants")}
                    className="inline-flex items-center gap-2 px-3.5 py-2 rounded-xl bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 text-sm font-medium cursor-pointer"
                  >
                    <Plus className="w-4 h-4" /> {t("Neuer Mandant", "New Tenant")}
                  </button>
                  <button
                    onClick={() => setActiveTab("pki")}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer shadow-lg shadow-sky-900/20"
                  >
                    <Award className="w-4 h-4" /> {t("CA / Zertifikat anlegen", "Create CA / Certificate")}
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                  <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    {t("Gültige Zertifikate", "Valid Certificates")}
                  </div>
                  <div className="text-3xl font-extrabold mt-2 text-emerald-500 tabular-nums">
                    {summary?.valid_certificates ?? 0}
                  </div>
                </div>
                <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                  <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    {t("Ablauf-Warnung (≤21d)", "Expiring Warning (≤21d)")}
                  </div>
                  <div className="text-3xl font-extrabold mt-2 text-amber-400 tabular-nums">
                    {summary?.expiring_warning ?? 0}
                  </div>
                </div>
                <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                  <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    {t("Kritisch / Mismatch", "Critical / Mismatch")}
                  </div>
                  <div className="text-3xl font-extrabold mt-2 text-rose-500 tabular-nums">
                    {(summary?.expiring_critical ?? 0) + (summary?.unhealthy_targets ?? 0)}
                  </div>
                </div>
                <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                  <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    {t("Interne CAs & Sub-CAs", "Internal CAs & Sub-CAs")}
                  </div>
                  <div className="text-3xl font-extrabold mt-2 text-sky-400 tabular-nums">{cas.length}</div>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
                  <h3 className="font-semibold text-base flex items-center gap-2">
                    <Activity className="w-4 h-4 text-sky-400" /> {t("Physische 4-Port-Listener-Trennung", "Physical 4-Port Listener Isolation")}
                  </h3>
                  <div className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                    <div className="py-2.5 flex items-center justify-between">
                      <span>{t("Admin WebGUI & CLI REST-API", "Admin WebGUI & CLI REST API")}</span>
                      <code className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-sky-400">
                        HTTPS {sys?.listeners.admin_https}
                      </code>
                    </div>
                    <div className="py-2.5 flex items-center justify-between">
                      <span>{t("Interner RFC-8555 ACME & Agent mTLS", "Internal RFC-8555 ACME & Agent mTLS")}</span>
                      <code className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-sky-400">
                        HTTPS {sys?.listeners.enroll_acme_mtls}
                      </code>
                    </div>
                    <div className="py-2.5 flex items-center justify-between">
                      <span>{t("Windows CA / AD-GPO (Modular)", "Windows CA / AD GPO (Modular)")}</span>
                      <code className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-purple-400">
                        HTTPS :8445
                      </code>
                    </div>
                    <div className="py-2.5 flex items-center justify-between">
                      <span>{t("Read-Only RFC-5280 CRL & OCSP", "Read-Only RFC-5280 CRL & OCSP")}</span>
                      <code className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-emerald-400">
                        HTTP {sys?.listeners.crl_ocsp_http}
                      </code>
                    </div>
                  </div>
                </div>

                <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
                  <h3 className="font-semibold text-base">{t("Letzte Audit-Ereignisse (SHA-256 verkettet)", "Recent Audit Events (SHA-256 Chained)")}</h3>
                  {audits.length === 0 ? (
                    <p className="text-sm text-slate-500">{t("Noch keine Einträge im ausgewählten Kontext.", "No entries in the selected context yet.")}</p>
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
                            <span className="text-slate-400 ml-2">{t("von", "by")} {a.actor}</span>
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
                <h3 className="text-lg font-bold mb-1">{t("Neuen Mandanten erstellen", "Create New Tenant")}</h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mb-5">
                  {t(
                    "Jeder Mandant erhält automatisch einen eigenen 256-Bit Data Encryption Key (DEK) und ist per PostgreSQL Row-Level Security isoliert.",
                    "Each tenant receives a dedicated 256-bit Data Encryption Key (DEK) and is isolated via PostgreSQL Row-Level Security."
                  )}
                </p>
                <form onSubmit={handleCreateTenant} className="space-y-4">
                  <div>
                    <label className="block text-xs font-medium mb-1">{t("Firmen- / Mandantenname *", "Company / Tenant Name *")}</label>
                    <input
                      value={tName}
                      onChange={(e) => {
                        setTName(e.target.value);
                        if (!tSlugTouched) setTSlug(previewSlug(e.target.value));
                      }}
                      required
                      placeholder="z. B. Muster Technik AG"
                      className="w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium mb-1">Technischer Slug (URL-Kennung) *</label>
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
                    <label className="block text-xs font-medium mb-1">Kontakt-E-Mail *</label>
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
                    {t("Mandant jetzt in PostgreSQL anlegen", "Create Tenant in PostgreSQL")}
                  </button>
                </form>
              </div>

              <div className="lg:col-span-3 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <h3 className="text-lg font-bold mb-4">{t("Aktive Mandanten", "Active Tenants")} ({tenants.length})</h3>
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
                            {ten.contact_email} · DEK-Speicherung:{" "}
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
                          {isSelected ? t("Aktiv ausgewählt", "Selected") : t("Auswählen", "Select")}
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
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* Root CA */}
                <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                  <h3 className="text-base font-bold mb-1">1. Eigene Root-CA anlegen (Offline-at-Rest)</h3>
                  <p className="text-xs text-slate-400 mb-4">
                    Wird mit deiner Root-Passphrase (Argon2id) gesperrt und nur zum Signieren einer Sub-CA entsperrt.
                  </p>
                  <form onSubmit={handleCreateRootCA} className="space-y-3">
                    <div className="grid grid-cols-2 gap-3">
                      <input
                        placeholder="Common Name (z. B. Corp Root G1)"
                        value={rcaCN}
                        onChange={(e) => setRcaCN(e.target.value)}
                        required
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                      <input
                        placeholder="Organisation (z. B. Muster AG)"
                        value={rcaOrg}
                        onChange={(e) => setRcaOrg(e.target.value)}
                        required
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                    </div>
                    <div className="grid grid-cols-2 gap-3">
                      <input
                        placeholder="Slug (optional, z. B. corp-root)"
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
                    <input
                      type="password"
                      minLength={12}
                      placeholder="Root-Offline-Passphrase (min. 12 Zeichen)"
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
                      Root-CA erzeugen
                    </button>
                  </form>
                </div>

                {/* Issuing Sub-CA */}
                <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                  <h3 className="text-base font-bold mb-1">2. Issuing Sub-CA ableiten (oder AD-CS CSR)</h3>
                  <p className="text-xs text-slate-400 mb-4">
                    Wähle eine eigene Root-CA aus oder erzeuge einen externen Sub-CA-CSR für Microsoft AD CS.
                  </p>
                  <form onSubmit={handleCreateSubCA} className="space-y-3">
                    <select
                      value={scaParent}
                      onChange={(e) => setScaParent(e.target.value)}
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                    >
                      <option value="">— Externer CSR (für bestehende Root-CA / Microsoft AD CS) —</option>
                      {rootCAs.map((r) => (
                        <option key={r.id} value={r.id}>
                          Eigene Root-CA: {r.common_name} ({r.slug})
                        </option>
                      ))}
                    </select>
                    {scaParent && (
                      <input
                        type="password"
                        placeholder="Passphrase der gewählten Root-CA zum Signieren"
                        value={scaPass}
                        onChange={(e) => setScaPass(e.target.value)}
                        required
                        className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                    )}
                    <div className="grid grid-cols-2 gap-3">
                      <input
                        placeholder="Sub-CA Common Name"
                        value={scaCN}
                        onChange={(e) => setScaCN(e.target.value)}
                        required
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                      <input
                        placeholder="Sub-CA Slug (z. B. issuing-01)"
                        value={scaSlug}
                        onChange={(e) => setScaSlug(e.target.value)}
                        required
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                      />
                    </div>
                    <button
                      type="submit"
                      disabled={busy}
                      className="w-full py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
                    >
                      {scaParent ? "Issuing Sub-CA signieren & aktivieren" : "Sub-CA CSR generieren"}
                    </button>
                  </form>
                  {generatedCSR && (
                    <pre className="mt-3 p-3 rounded-xl bg-slate-950 text-xs text-emerald-300 overflow-x-auto">
                      {generatedCSR}
                    </pre>
                  )}
                </div>
              </div>

              {/* CA List */}
              <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <h3 className="text-base font-bold mb-3">Vorhandene CAs &amp; Sperrlisten-Endpunkte (Port 8080)</h3>
                {cas.length === 0 ? (
                  <p className="text-sm text-slate-400">Noch keine CA in diesem Mandanten angelegt.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead>
                        <tr className="text-left text-xs text-slate-400 border-b border-slate-800">
                          <th className="py-2">Name / Slug</th>
                          <th className="py-2">Typ</th>
                          <th className="py-2">Status</th>
                          <th className="py-2">CRL &amp; OCSP Endpunkte</th>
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
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {/* Issue Cert & EAB */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                  <h3 className="text-base font-bold mb-3">Internes Zertifikat ausstellen</h3>
                  <form onSubmit={handleIssueInternalCert} className="space-y-3">
                    <select
                      value={certSubCA}
                      onChange={(e) => setCertSubCA(e.target.value)}
                      required
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                    >
                      <option value="">— Aktive Issuing Sub-CA wählen —</option>
                      {subCAs.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.common_name} ({s.slug})
                        </option>
                      ))}
                    </select>
                    <div className="grid grid-cols-2 gap-3">
                      <input
                        placeholder="Anzeigename (z. B. Exchange Mail)"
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
                        <option value="domain_controller">Windows DC (LDAPS + KDC)</option>
                        <option value="exchange_mail">Microsoft Exchange</option>
                        <option value="nps_radius">Windows NPS (RADIUS 802.1X)</option>
                        <option value="tls_client">TLS Client (Agent mTLS)</option>
                      </select>
                    </div>
                    <input
                      placeholder="Common Name (FQDN, z. B. mail.firma.intern)"
                      value={certCN}
                      onChange={(e) => setCertCN(e.target.value)}
                      required
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                    />
                    <div className="grid grid-cols-3 gap-3">
                      <input
                        placeholder="Zusätzliche SANs (kommagetrennt)"
                        value={certSANs}
                        onChange={(e) => setCertSANs(e.target.value)}
                        className="col-span-2 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                      />
                      <input
                        type="number"
                        value={certDays}
                        onChange={(e) => setCertDays(Number(e.target.value))}
                        className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      />
                    </div>
                    <button
                      type="submit"
                      disabled={busy || subCAs.length === 0}
                      className="w-full py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
                    >
                      Zertifikat jetzt ausstellen
                    </button>
                  </form>
                </div>

                <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                  <h3 className="text-base font-bold mb-3">Interner ACME EAB-Generator (Synology / win-acme)</h3>
                  <form onSubmit={handleCreateEAB} className="space-y-3">
                    <select
                      value={eabSubCA}
                      onChange={(e) => setEabSubCA(e.target.value)}
                      required
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                    >
                      <option value="">— Issuing Sub-CA wählen —</option>
                      {subCAs.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.common_name} ({s.slug})
                        </option>
                      ))}
                    </select>
                    <input
                      placeholder="Beschreibung (z. B. Synology NAS01)"
                      value={eabDesc}
                      onChange={(e) => setEabDesc(e.target.value)}
                      required
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                    />
                    <input
                      placeholder="Erlaubte FQDNs / Wildcards (z. B. nas01.intern.lan,*.nas.intern.lan)"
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
                      EAB-Token generieren
                    </button>
                  </form>
                  {eabSnippet && (
                    <div className="mt-3 relative">
                      <button
                        onClick={() => {
                          navigator.clipboard.writeText(eabSnippet);
                          pushToast("ok", "Befehle in Zwischenablage kopiert.");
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

              {/* Certificates Table */}
              <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <h3 className="text-base font-bold mb-3">Ausgestellte Zertifikate ({certs.length})</h3>
                {certs.length === 0 ? (
                  <p className="text-sm text-slate-400">Noch keine Zertifikate vorhanden.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead>
                        <tr className="text-left text-xs text-slate-400 border-b border-slate-800">
                          <th className="py-2">Name</th>
                          <th className="py-2">Common Name</th>
                          <th className="py-2">Profil</th>
                          <th className="py-2">Gültig bis</th>
                          <th className="py-2">Status</th>
                          <th className="py-2">Aktion</th>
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
                              {c.status !== "revoked" && (
                                <button
                                  onClick={() => handleRevokeCert(c.id)}
                                  className="px-2.5 py-1 rounded-lg bg-rose-500/15 hover:bg-rose-500/30 text-rose-300 text-xs font-semibold cursor-pointer"
                                >
                                  Widerrufen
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
            </div>
          )}

          {/* ==================== TAB 4: TARGETS, AGENTS & LIVE SCANNER ==================== */}
          {activeTab === "targets" && (
            <TargetsAndAgentsView
              tenantId={selectedTenantId}
              lang={lang}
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
            <MonitoringAndSSOView
              tenantId={selectedTenantId}
              lang={lang}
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
            <FirewallMatrixView tenantId={selectedTenantId} lang={lang} pushToast={pushToast} />
          )}

          {/* ==================== TAB 6B: WINDOWS CA & AD AUTO-ENROLLMENT ==================== */}
          {activeTab === "ad_enroll" && (
            <ADAutoEnrollmentView
              tenantId={selectedTenantId}
              lang={lang}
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
                  <KeyRound className="w-4 h-4 text-sky-400" /> {t("Eigenes Passwort ändern", "Change Password")}
                </h3>
                <p className="text-xs text-slate-400 mb-4">
                  {t(
                    "Wird mit Argon2id (64 MB Memory-Hardness) gehasht und sofort in PostgreSQL 17 gespeichert.",
                    "Hashed using Argon2id (64 MB memory-hardness) and persisted immediately in PostgreSQL 17."
                  )}
                </p>
                <form onSubmit={handleChangePassword} className="space-y-3">
                  <input
                    type="password"
                    placeholder={t("Aktuelles Passwort", "Current Password")}
                    value={oldPassword}
                    onChange={(e) => setOldPassword(e.target.value)}
                    required
                    className="w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  />
                  <input
                    type="password"
                    minLength={10}
                    placeholder={t("Neues Passwort (mindestens 10 Zeichen)", "New Password (min. 10 characters)")}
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
                    {t("Passwort speichern", "Save Password")}
                  </button>
                </form>
              </div>

              <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <h3 className="text-lg font-bold mb-1">{t("Zwei-Faktor-Authentifizierung (TOTP)", "Two-Factor Authentication (TOTP)")}</h3>
                <p className="text-xs text-slate-400 mb-4">
                  {t("Aktueller Status:", "Current Status:")}{" "}
                  <strong className={me.totp_enabled ? "text-emerald-400" : "text-amber-400"}>
                    {me.totp_enabled ? t("Aktiviert (RFC 6238)", "Enabled (RFC 6238)") : t("Noch nicht aktiviert", "Not enabled yet")}
                  </strong>
                </p>

                {!mfaQRDataUrl ? (
                  <button
                    onClick={handleStartMFASetup}
                    disabled={busy}
                    className="py-2.5 px-4 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold cursor-pointer"
                  >
                    {me.totp_enabled ? t("Neues TOTP-Gerät einrichten", "Configure New TOTP Device") : t("TOTP QR-Code jetzt generieren", "Generate TOTP QR Code")}
                  </button>
                ) : (
                  <form onSubmit={handleConfirmMFA} className="space-y-4">
                    <div className="flex items-center gap-4">
                      <img src={mfaQRDataUrl} alt="TOTP QR Code" className="w-36 h-36 rounded-xl bg-white p-2" />
                      <div className="text-xs space-y-2">
                        <p className="text-slate-300">
                          Scanne den QR-Code mit Bitwarden oder Microsoft Authenticator und gib den 6-stelligen Code zur
                          Bestätigung ein:
                        </p>
                        <code className="block p-2 rounded bg-slate-950 text-sky-300 break-all">{mfaSecret}</code>
                      </div>
                    </div>
                    <div className="flex gap-3">
                      <input
                        value={mfaCode}
                        onChange={(e) => setMfaCode(e.target.value)}
                        maxLength={6}
                        placeholder="6-stelliger Code"
                        required
                        className="flex-1 px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm tracking-widest"
                      />
                      <button
                        type="submit"
                        disabled={busy}
                        className="px-5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold cursor-pointer"
                      >
                        MFA aktivieren
                      </button>
                    </div>
                  </form>
                )}
              </div>
            </div>
          )}

          {/* ==================== TAB 6: SYSTEM, DB ENCRYPTION & AUDIT ==================== */}
          {activeTab === "system" && (
            <div className="space-y-6">
              <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-6">
                <div className="max-w-2xl space-y-1.5">
                  <div className="flex items-center gap-2.5">
                    {sys?.db_encryption_enabled ? (
                      <Lock className="w-5 h-5 text-sky-400" />
                    ) : (
                      <Unlock className="w-5 h-5 text-amber-400" />
                    )}
                    <h3 className="text-lg font-bold">
                      {t("PostgreSQL-Feldverschlüsselung:", "PostgreSQL Field Encryption:")}{" "}
                      {sys?.db_encryption_enabled ? t("EIN (AES-256-GCM Envelope)", "ON (AES-256-GCM Envelope)") : t("AUS (Klartext in DB)", "OFF (Plaintext in DB)")}
                    </h3>
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    {t(
                      "Steuert, ob Private Keys, Mandanten-DEKs und API-Zugangsdaten in PostgreSQL AES-256-GCM-verschlüsselt (v=1) oder unverschlüsselt im Klartext (v=0) gespeichert werden. Beim Umschalten werden alle Datensätze verlustfrei migriert.",
                      "Controls whether private keys, tenant DEKs and API credentials are stored AES-256-GCM encrypted (v=1) or plaintext (v=0) in PostgreSQL. Toggling losslessly migrates all existing records."
                    )}
                  </p>
                </div>

                <div className="flex gap-3">
                  <button
                    onClick={() => handleToggleEncryption(true)}
                    disabled={busy || sys?.db_encryption_enabled === true}
                    className="px-4 py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
                  >
                    {t("Verschlüsselung EINSCHALTEN (AES-256)", "ENABLE Encryption (AES-256)")}
                  </button>
                  <button
                    onClick={() => handleToggleEncryption(false)}
                    disabled={busy || sys?.db_encryption_enabled === false}
                    className="px-4 py-2.5 rounded-xl bg-amber-600 hover:bg-amber-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
                  >
                    {t("Verschlüsselung AUSSCHALTEN (Klartext)", "DISABLE Encryption (Plaintext)")}
                  </button>
                </div>
              </div>

              <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <h3 className="text-lg font-bold">{t("Manipulationssicheres SHA-256 Audit-Log", "Tamper-Evident SHA-256 Audit Log")}</h3>
                    {auditResult && (
                      <p className="text-xs text-emerald-400 mt-1">
                        ✅ {t("Kryptografische Prüfung erfolgreich:", "Cryptographic verification succeeded:")} {auditResult.verified_entries} {t("verkettete Einträge bestätigt.", "chained entries verified.")}
                      </p>
                    )}
                  </div>
                  <button
                    onClick={handleVerifyAudit}
                    disabled={busy}
                    className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold cursor-pointer"
                  >
                    {t("Hashkette jetzt verifizieren", "Verify Hash Chain")}
                  </button>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="text-left text-slate-400 border-b border-slate-800">
                        <th className="py-2">Seq</th>
                        <th className="py-2">Zeitpunkt (UTC)</th>
                        <th className="py-2">Akteur</th>
                        <th className="py-2">Aktion</th>
                        <th className="py-2">Ressource</th>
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
            </div>
          )}
        </main>
      </div>
      <HelpAndChangelogModal open={helpOpen} lang={lang} onClose={() => setHelpOpen(false)} />
    </div>
  );
}
