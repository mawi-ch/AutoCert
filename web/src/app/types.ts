/** All pages; the order does not matter, the navigation lives in useNavGroups. Part of the URL: #/<tab>/<subtab>. */
export const TAB_KEYS = [
  "dashboard",
  "vault",
  "public_acme",
  "pki",
  "client_access",
  "targets",
  "monitoring",
  "tenants",
  "users",
  "modules",
  "system",
  "account",
  "wizard",
] as const;

export type TabKey = (typeof TAB_KEYS)[number];

export interface ToastMsg {
  id: number;
  kind: "ok" | "err";
  text: string;
}
