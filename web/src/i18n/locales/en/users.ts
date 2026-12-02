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
};

export default users;
