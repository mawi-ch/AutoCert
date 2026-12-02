import type { de } from "./locales/de";

export const SUPPORTED_LANGS = ["de", "en"] as const;
export type Lang = (typeof SUPPORTED_LANGS)[number];
export const DEFAULT_LANG: Lang = "de";

export const LOCALE_LABELS: Record<Lang, string> = {
  de: "Deutsch",
  en: "English",
};

/** Struktur aller Übersetzungen: Namespace → Schlüssel → Text. Die deutsche Sprachdatei ist die Referenz. */
export type Messages = {
  [N in keyof typeof de]: { [K in keyof (typeof de)[N]]: string };
};

/** Alle gültigen Übersetzungsschlüssel in der Form `namespace.key` (vom Compiler geprüft). */
export type MessageKey = {
  [N in keyof Messages & string]: `${N}.${keyof Messages[N] & string}`;
}[keyof Messages & string];

export type MessageParams = Record<string, string | number>;
