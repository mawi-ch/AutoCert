import { de, type LocaleMessages } from "./locales/de";
import { en } from "./locales/en";

export const SUPPORTED_LANGS = ["de", "en"] as const;
export type Lang = (typeof SUPPORTED_LANGS)[number];

export const LOCALE_LABELS: Record<Lang, string> = {
  de: "Deutsch",
  en: "English",
};

export const locales: Record<Lang, LocaleMessages> = {
  de,
  en,
};

export function tr(lang: Lang | undefined, deText: string, enText: string): string {
  return lang === "en" ? enText : deText;
}
