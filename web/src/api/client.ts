import { currentLang, translate } from "../i18n";
import { triggerBlobDownload } from "../lib/download";

export function isAbortError(err: unknown): boolean {
  return err instanceof DOMException && err.name === "AbortError";
}

export function asArray<T>(val: T[] | null | undefined): T[] {
  return Array.isArray(val) ? val : [];
}

let onUnauthorizedHandler: (() => void) | null = null;

export function setOnUnauthorized(fn: () => void) {
  onUnauthorizedHandler = fn;
}

// --- Session extension (sliding session) ------------------------------------------------------
// Tokens are short-lived (idle timeout, 30 min on the server). With activity the token is renewed after 10 min;
// without activity it expires. The server enforces the absolute session limit (8 h).
const REFRESH_AFTER_SECONDS = 600;
let refreshInFlight: Promise<void> | null = null;

function tokenIssuedAt(tok: string): number {
  try {
    const payload = tok.split(".")[0].replace(/-/g, "+").replace(/_/g, "/");
    return Number(JSON.parse(atob(payload)).iat) || 0;
  } catch {
    return 0;
  }
}

/** Adopts a token newly issued by the server (e.g. after a password/MFA change). */
export function adoptSessionToken(tok?: string) {
  if (tok) sessionStorage.setItem("autocert_token", tok);
}

async function refreshSessionIfDue(path: string): Promise<void> {
  if (path === "/api/v1/auth/login" || path === "/api/v1/auth/refresh" || path === "/api/v1/auth/logout") return;
  const tok = sessionStorage.getItem("autocert_token") ?? "";
  const iat = tokenIssuedAt(tok);
  if (!tok || !iat || Date.now() / 1000 - iat < REFRESH_AFTER_SECONDS) return;
  if (!refreshInFlight) {
    refreshInFlight = (async () => {
      try {
        const res = await fetch("/api/v1/auth/refresh", {
          method: "POST",
          headers: { Authorization: `Bearer ${tok}` },
        });
        if (res.ok) adoptSessionToken(((await res.json()) as { token?: string }).token);
      } catch {
        /* network error: the existing token stays valid until it expires */
      } finally {
        refreshInFlight = null;
      }
    })();
  }
  await refreshInFlight;
}

export async function apiRequest<T>(
  path: string,
  options: { method?: string; body?: unknown; token?: string; tenantId?: string; signal?: AbortSignal } = {}
): Promise<T> {
  await refreshSessionIfDue(path);
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  // The (possibly renewed) token kept in sessionStorage takes precedence over a passed, possibly stale one.
  const tok = sessionStorage.getItem("autocert_token") || options.token || "";
  const tid = options.tenantId ?? sessionStorage.getItem("autocert_tenant") ?? "";
  headers["Accept-Language"] = currentLang();
  if (tok) headers["Authorization"] = `Bearer ${tok}`;
  if (tid) headers["X-Tenant-ID"] = tid;

  const res = await fetch(path, {
    method: options.method ?? "GET",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    signal: options.signal,
  });

  const data = await res.json().catch(() => ({}));
  // 401 at login and at password confirmation (change password, MFA) means "wrong password",
  // not "session expired" – the session must not be ended there.
  const isCredentialCheck =
    path === "/api/v1/auth/login" ||
    path === "/api/v1/auth/change-password" ||
    path === "/api/v1/auth/mfa/disable" ||
    path === "/api/v1/auth/mfa/recovery-codes" ||
    path === "/api/v1/audit/archive";
  if (res.status === 401 && !isCredentialCheck) {
    if (onUnauthorizedHandler) onUnauthorizedHandler();
    throw new Error(data.error || translate(currentLang(), "common.sessionExpired"));
  }
  if (!res.ok) {
    throw new Error(data.error || translate(currentLang(), "common.requestFailed", { status: res.status }));
  }
  return data as T;
}

/** Downloads a file with the session token; with body as POST (e.g. backup with password). */
export async function downloadAuthorizedFile(path: string, filename: string, body?: unknown): Promise<void> {
  await refreshSessionIfDue(path);
  const headers: Record<string, string> = { "Accept-Language": currentLang() };
  const tok = sessionStorage.getItem("autocert_token") ?? "";
  const tid = sessionStorage.getItem("autocert_tenant") ?? "";
  if (tok) headers["Authorization"] = `Bearer ${tok}`;
  if (tid) headers["X-Tenant-ID"] = tid;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, body === undefined ? { headers } : { method: "POST", headers, body: JSON.stringify(body) });
  if (res.status === 401) {
    const errData = await res.json().catch(() => ({}));
    if (path !== "/api/v1/system/backup/download" && onUnauthorizedHandler) onUnauthorizedHandler();
    throw new Error(errData.error || translate(currentLang(), "common.sessionExpired"));
  }
  if (!res.ok) {
    const errData = await res.json().catch(() => ({}));
    throw new Error(errData.error || translate(currentLang(), "common.downloadFailed", { status: res.status }));
  }
  const blob = await res.blob();
  triggerBlobDownload(blob, filename);
}

export function previewSlug(raw: string): string {
  return raw
    .toLowerCase()
    .trim()
    .replace(/ä/g, "ae")
    .replace(/ö/g, "oe")
    .replace(/ü/g, "ue")
    .replace(/ß/g, "ss")
    .replace(/[\s_]+/g, "-")
    .replace(/[^a-z0-9-]/g, "")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "");
}

/** Uploads files as multipart/form-data (field name `field`) with the session token and returns the JSON answer. */
export async function uploadFiles<T>(path: string, field: string, files: File[]): Promise<T> {
  await refreshSessionIfDue(path);
  const headers: Record<string, string> = { "Accept-Language": currentLang() };
  const tok = sessionStorage.getItem("autocert_token") ?? "";
  if (tok) headers["Authorization"] = `Bearer ${tok}`;
  const form = new FormData();
  for (const f of files) form.append(field, f, f.name);
  const res = await fetch(path, { method: "POST", headers, body: form });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && onUnauthorizedHandler) onUnauthorizedHandler();
  if (!res.ok) {
    throw new Error(data.error || translate(currentLang(), "common.requestFailed", { status: res.status }));
  }
  return data as T;
}
