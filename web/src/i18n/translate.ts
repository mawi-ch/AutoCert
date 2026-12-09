import { de } from "./locales/de";
import { en } from "./locales/en";
import { DEFAULT_LANG, SUPPORTED_LANGS, type Lang, type MessageKey, type MessageParams, type Messages } from "./types";

const catalogs: Record<Lang, Messages> = { de, en };

const STORAGE_KEY = "autocert_lang";

/** Ermittelt die Startsprache: gespeicherte Auswahl, sonst Browsersprache, sonst Deutsch. */
export function detectLang(): Lang {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored && (SUPPORTED_LANGS as readonly string[]).includes(stored)) return stored as Lang;
    const nav = (typeof navigator !== "undefined" ? navigator.language : "").toLowerCase();
    const match = SUPPORTED_LANGS.find((l) => nav === l || nav.startsWith(l + "-"));
    if (match) return match;
  } catch {
    /* localStorage nicht verfügbar */
  }
  return DEFAULT_LANG;
}

export function persistLang(lang: Lang) {
  try {
    localStorage.setItem(STORAGE_KEY, lang);
  } catch {
    /* ignorieren */
  }
}

function lookup(lang: Lang, key: string): string | undefined {
  const dot = key.indexOf(".");
  if (dot < 0) return undefined;
  const ns = (catalogs[lang] as Record<string, Record<string, string>>)[key.slice(0, dot)];
  return ns?.[key.slice(dot + 1)];
}

/** Ersetzt `{name}`-Platzhalter. Unbekannte Platzhalter bleiben sichtbar stehen (Fehler fallen so auf). */
export function interpolate(message: string, params?: MessageParams): string {
  if (!params) return message;
  return message.replace(/\{(\w+)\}/g, (whole, name: string) => (name in params ? String(params[name]) : whole));
}

/**
 * Übersetzt einen Schlüssel. Fehlt der Text in der Zielsprache, wird auf Deutsch zurückgefallen;
 * fehlt er auch dort, erscheint der Schlüssel selbst (nur durch Tippfehler an Aufrufstellen möglich,
 * die der Compiler über `MessageKey` ohnehin verhindert).
 */
export function translate(lang: Lang, key: MessageKey, params?: MessageParams): string {
  return interpolate(lookup(lang, key) ?? lookup(DEFAULT_LANG, key) ?? key, params);
}

/** Returns the language after `lang` in SUPPORTED_LANGS (wraps around), used by the language toggle. */
export function nextLang(lang: Lang): Lang {
  const i = SUPPORTED_LANGS.indexOf(lang);
  return SUPPORTED_LANGS[(i + 1) % SUPPORTED_LANGS.length];
}
