export type TabKey =
  | "dashboard"
  | "tenants"
  | "users"
  | "public_acme"
  | "pki"
  | "ad_enroll"
  | "vault"
  | "targets"
  | "monitoring"
  | "firewall"
  | "account"
  | "system";

export interface ToastMsg {
  id: number;
  kind: "ok" | "err";
  text: string;
}
