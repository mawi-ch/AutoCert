import { currentLang, translate } from "../i18n";

export function asArray<T>(val: T[] | null | undefined): T[] {
  return Array.isArray(val) ? val : [];
}

let onUnauthorizedHandler: (() => void) | null = null;

export function setOnUnauthorized(fn: () => void) {
  onUnauthorizedHandler = fn;
}

// --- Sitzungs-Verlängerung (Sliding Session) ---------------------------------------------------
// Tokens sind kurzlebig (Idle-Timeout, serverseitig 30 min). Bei Aktivität wird das Token nach 10 min erneuert;
// ohne Aktivität läuft es ab. Die absolute Sitzungsgrenze (8 h) setzt der Server durch.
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

/** Übernimmt ein vom Server neu ausgestelltes Token (z. B. nach Passwort-/MFA-Änderung). */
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
        /* Netzwerkfehler: das bestehende Token bleibt bis zum Ablauf gültig */
      } finally {
        refreshInFlight = null;
      }
    })();
  }
  await refreshInFlight;
}

export async function apiRequest<T>(
  path: string,
  options: { method?: string; body?: unknown; token?: string; tenantId?: string } = {}
): Promise<T> {
  await refreshSessionIfDue(path);
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  // Das im sessionStorage gehaltene (ggf. erneuerte) Token hat Vorrang vor einem übergebenen, evtl. veralteten.
  const tok = sessionStorage.getItem("autocert_token") || options.token || "";
  const tid = options.tenantId ?? sessionStorage.getItem("autocert_tenant") ?? "";
  headers["Accept-Language"] = currentLang();
  if (tok) headers["Authorization"] = `Bearer ${tok}`;
  if (tid) headers["X-Tenant-ID"] = tid;

  const res = await fetch(path, {
    method: options.method ?? "GET",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const data = await res.json().catch(() => ({}));
  // 401 bei Login und bei der Passwort-Bestätigung (Passwort ändern, MFA) heisst "falsches Passwort",
  // nicht "Sitzung abgelaufen" – dort darf die Sitzung nicht beendet werden.
  const isCredentialCheck =
    path === "/api/v1/auth/login" ||
    path === "/api/v1/auth/change-password" ||
    path === "/api/v1/auth/mfa/disable";
  if (res.status === 401 && !isCredentialCheck) {
    if (onUnauthorizedHandler) onUnauthorizedHandler();
    throw new Error(data.error || translate(currentLang(), "common.sessionExpired"));
  }
  if (!res.ok) {
    throw new Error(data.error || translate(currentLang(), "common.requestFailed", { status: res.status }));
  }
  return data as T;
}

/** Lädt eine Datei mit Sitzungstoken herunter; mit body als POST (z. B. Backup mit Passwort). */
export async function downloadAuthorizedFile(path: string, filename: string, body?: unknown): Promise<void> {
  const headers: Record<string, string> = { "Accept-Language": currentLang() };
  const tok = sessionStorage.getItem("autocert_token") ?? "";
  const tid = sessionStorage.getItem("autocert_tenant") ?? "";
  if (tok) headers["Authorization"] = `Bearer ${tok}`;
  if (tid) headers["X-Tenant-ID"] = tid;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, body === undefined ? { headers } : { method: "POST", headers, body: JSON.stringify(body) });
  if (!res.ok) {
    const errData = await res.json().catch(() => ({}));
    throw new Error(errData.error || translate(currentLang(), "common.downloadFailed", { status: res.status }));
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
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
