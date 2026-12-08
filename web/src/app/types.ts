/** Alle Seiten; die Reihenfolge ist egal, die Navigation steht in useNavGroups. Teil der URL: #/<tab>/<untertab>. */
export const TAB_KEYS = [
  "dashboard",
  "vault",
  "public_acme",
  "pki",
  "client_access",
  "ad_enroll",
  "targets",
  "monitoring",
  "firewall",
  "tenants",
  "users",
  "sso",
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
