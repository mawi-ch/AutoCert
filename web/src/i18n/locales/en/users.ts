import type { Messages } from "../../types";

const users: Messages["users"] = {
  userCreated: "User created.",
  userRoleUpdated: "User role updated.",
  deleteUser: "Delete user?",
  accountDeletedPermanentlyExisting: "The account \"{name}\" will be deleted permanently; existing sessions become invalid immediately.",
  userDeleted: "User deleted.",
  lockoutProtectionActiveLast: "Lockout protection active: The last active GlobalSuperAdmin cannot be deleted, disabled, or demoted on the server (HTTP 409 Conflict).",
  createUserAdmin: "Create User / Admin",
  username: "Username *",
  passwordMin10Chars: "Password (min. 10 chars) *",
  globalRole: "Global Role",
  tenantUserGlobalRole: "— Tenant User (no global role) —",
  createUser: "Create User",
  usersRbacRoles: "Users & RBAC Roles",
  user: "User",
  role: "Role",
  actions: "Actions",
  you: "You",
  active: "Active",
  disabled: "Disabled",
  authSource: "Sign-in via",
  authLocal: "Local account (password)",
  authAd: "Active Directory (LDAPS)",
  authEntra: "Microsoft Entra ID",
  authSsoHint: "User name = UPN (e.g. max@company.com). No password in AutoCert; you set the role here. Set up AD or Entra ID in the “SSO” tab.",
  pageHint: "Who may sign in and with which role – locally, via Active Directory or Entra ID.",
  tabUsers: "Users",
};

export default users;
