import type { SystemInfo } from "../api";

/** Basis-URL des ACME-Listeners wie der Server sie selbst ausgibt (Basis-Domain + laufender Port). */
export function acmeBaseUrl(sys: SystemInfo | null): string {
  const addr = sys?.listeners.enroll_acme || ":8444";
  const port = addr.slice(addr.lastIndexOf(":") + 1) || "8444";
  return `https://${sys?.base_domain || window.location.hostname}:${port}/acme`;
}
