import React, { useEffect, useState } from "react";
import { Plus, ShieldAlert, Trash2, UserCheck, Users } from "lucide-react";
import { Tenant, UserAccountItem, apiRequest, asArray } from "../../api";
import { useI18n } from "../../i18n";
import { useConfirm } from "../../components/ConfirmDialog";
import { PasswordConfirmFields } from "../../components/PasswordConfirmFields";

interface Props {
  isSuperAdmin: boolean;
  currentUserId: string;
  tenants: Tenant[];
  pushToast: (kind: "ok" | "err", msg: string) => void;
}

export function UsersAndRbacView({ isSuperAdmin, currentUserId, tenants, pushToast }: Props) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const [users, setUsers] = useState<UserAccountItem[]>([]);
  const [busy, setBusy] = useState(false);

  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [authSource, setAuthSource] = useState("local");
  const [globalRole, setGlobalRole] = useState("");
  const [tenantId, setTenantId] = useState(tenants[0]?.id || "");
  const [tenantRole, setTenantRole] = useState("TenantAdmin");

  async function loadUsers() {
    try {
      const list = await apiRequest<UserAccountItem[]>("/api/v1/users");
      setUsers(asArray(list));
    } catch (err) {
      pushToast("err", (err as Error).message);
    }
  }

  useEffect(() => {
    void loadUsers();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function handleCreateUser(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await apiRequest("/api/v1/users", {
        method: "POST",
        body: {
          username,
          email,
          password: authSource === "local" ? password : "",
          auth_source: authSource,
          global_role: globalRole,
          tenant_id: globalRole ? "" : tenantId,
          tenant_role: globalRole ? "" : tenantRole,
          disabled: false,
        },
      });
      setUsername("");
      setEmail("");
      setPassword("");
      pushToast("ok", t("users.userCreated"));
      await loadUsers();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleUpdateRole(u: UserAccountItem, newGlobalRole: string, newTenantRole: string, disabled: boolean) {
    setBusy(true);
    try {
      await apiRequest(`/api/v1/users/${u.id}`, {
        method: "PUT",
        body: {
          global_role: newGlobalRole,
          tenant_role: newTenantRole,
          disabled,
        },
      });
      pushToast("ok", t("users.userRoleUpdated"));
      await loadUsers();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteUser(id: string) {
    const name = users.find((u) => u.id === id)?.username ?? id;
    const decision = await confirm({
      title: t("users.deleteUser"),
      message: t("users.accountDeletedPermanentlyExisting", { name }),
      confirmLabel: t("common.delete"),
      requireText: name,
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/users/${id}`, { method: "DELETE" });
      pushToast("ok", t("users.userDeleted"));
      await loadUsers();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="p-4 rounded-2xl bg-sky-50 dark:bg-sky-950/30 border border-sky-200 dark:border-sky-800 flex items-center gap-3 text-xs text-slate-700 dark:text-slate-300">
        <ShieldAlert className="w-5 h-5 text-sky-600 dark:text-sky-400 shrink-0" />
        <span>
          {t("users.lockoutProtectionActiveLast")}
        </span>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
          <h3 className="text-base font-bold flex items-center gap-2">
            <Plus className="w-4 h-4 text-sky-500" /> {t("users.createUserAdmin")}
          </h3>
          <form onSubmit={handleCreateUser} className="space-y-3">
            <label className="block text-xs font-medium">
              {t("users.authSource")}
              <select
                value={authSource}
                onChange={(e) => setAuthSource(e.target.value)}
                className="mt-1 w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-normal"
              >
                <option value="local">{t("users.authLocal")}</option>
                <option value="ad_ldaps">{t("users.authAd")}</option>
                <option value="entra_oidc">{t("users.authEntra")}</option>
              </select>
              {authSource !== "local" && <span className="block mt-1 font-normal text-slate-500">{t("users.authSsoHint")}</span>}
            </label>
            <div className="grid grid-cols-2 gap-3">
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
                placeholder={t("users.username")}
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@example.com"
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
            </div>
            {authSource === "local" && (
              <PasswordConfirmFields
                minLength={10}
                value={password}
                onChange={setPassword}
                placeholder={t("users.passwordMin10Chars")}
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
            )}
            {isSuperAdmin && (
              <div>
                <label className="block text-xs font-medium mb-1">{t("users.globalRole")}</label>
                <select
                  value={globalRole}
                  onChange={(e) => setGlobalRole(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  <option value="">{t("users.tenantUserGlobalRole")}</option>
                  <option value="GlobalSuperAdmin">GlobalSuperAdmin</option>
                  <option value="GlobalAuditor">GlobalAuditor</option>
                </select>
              </div>
            )}
            {!globalRole && (
              <div className="grid grid-cols-2 gap-3">
                <select
                  value={tenantId}
                  onChange={(e) => setTenantId(e.target.value)}
                  disabled={!isSuperAdmin}
                  className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  {tenants.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name}
                    </option>
                  ))}
                </select>
                <select
                  value={tenantRole}
                  onChange={(e) => setTenantRole(e.target.value)}
                  className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  <option value="TenantAdmin">TenantAdmin</option>
                  <option value="PKIOperator">PKIOperator</option>
                  <option value="DeployOperator">DeployOperator</option>
                  <option value="TenantAuditor">TenantAuditor</option>
                </select>
              </div>
            )}
            <button
              type="submit"
              disabled={busy}
              className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
            >
              {t("users.createUser")}
            </button>
          </form>
        </div>

        <div className="lg:col-span-7 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
          <h3 className="text-base font-bold flex items-center gap-2">
            <Users className="w-4 h-4 text-sky-500" /> {t("users.usersRbacRoles")} ({users.length})
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-slate-400 border-b border-slate-200 dark:border-slate-800">
                  <th className="py-2">{t("users.user")}</th>
                  <th className="py-2">{t("users.role")}</th>
                  <th className="py-2">MFA</th>
                  <th className="py-2">{t("common.status")}</th>
                  <th className="py-2 text-right">{t("users.actions")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {users.map((u) => (
                  <tr key={u.id}>
                    <td className="py-2.5">
                      <div className="font-semibold flex items-center gap-1.5">
                        <UserCheck className="w-3.5 h-3.5 text-sky-500" /> {u.username}
                        {u.id === currentUserId && (
                          <span className="px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-600 dark:text-sky-300 text-[10px]">
                            {t("users.you")}
                          </span>
                        )}
                      </div>
                      <div className="text-slate-500">{u.email || "—"}</div>
                    </td>
                    <td className="py-2.5 font-mono">
                      {u.global_role ? (
                        <span className="px-2 py-0.5 rounded bg-amber-500/20 text-amber-800 dark:text-amber-200">
                          {u.global_role}
                        </span>
                      ) : (
                        <select
                          value={u.tenant_role || "TenantAuditor"}
                          disabled={busy}
                          onChange={(e) => handleUpdateRole(u, "", e.target.value, u.disabled)}
                          className="px-2 py-1 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800"
                        >
                          <option value="TenantAdmin">TenantAdmin</option>
                          <option value="PKIOperator">PKIOperator</option>
                          <option value="DeployOperator">DeployOperator</option>
                          <option value="TenantAuditor">TenantAuditor</option>
                        </select>
                      )}
                    </td>
                    <td className="py-2.5">{u.totp_enabled ? "TOTP ✓" : "—"}</td>
                    <td className="py-2.5">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => handleUpdateRole(u, u.global_role || "", u.tenant_role || "", !u.disabled)}
                        className={`px-2 py-0.5 rounded-full font-semibold cursor-pointer ${
                          !u.disabled
                            ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                            : "bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-400"
                        }`}
                      >
                        {!u.disabled ? t("users.active") : t("users.disabled")}
                      </button>
                    </td>
                    <td className="py-2.5 text-right">
                      <button
                        type="button"
                        disabled={busy || u.id === currentUserId}
                        onClick={() => handleDeleteUser(u.id)}
                        className="p-1.5 rounded-lg hover:bg-rose-500/20 text-rose-500 disabled:opacity-30 cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
