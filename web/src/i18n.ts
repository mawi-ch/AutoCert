export type Lang = "de" | "en";

export function tr(lang: Lang | undefined, de: string, en: string): string {
  return lang === "en" ? en : de;
}
