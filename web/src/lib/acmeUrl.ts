import type { SystemInfo } from "../api";

/** Base URL of the ACME listener as the server itself reports it (base domain + running port). */
export function acmeBaseUrl(sys: SystemInfo | null): string {
  const addr = sys?.listeners.enroll_acme || ":8444";
  const port = addr.slice(addr.lastIndexOf(":") + 1) || "8444";
  return `https://${sys?.base_domain || window.location.hostname}:${port}/acme`;
}
