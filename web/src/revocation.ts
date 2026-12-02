import type { Lang } from "./i18n";

/** RFC-5280-Widerrufsgründe, die AutoCert unterstützt (Wert = CRLReason-Code). */
export function revokeReasonOptions(lang: Lang | undefined): { value: string; label: string }[] {
  const en = lang === "en";
  return [
    { value: "0", label: en ? "Unspecified (0)" : "Nicht angegeben (0)" },
    { value: "1", label: en ? "Key compromise (1)" : "Schlüssel kompromittiert (1)" },
    { value: "4", label: en ? "Superseded (4)" : "Ersetzt (4)" },
    { value: "5", label: en ? "Cessation of operation (5)" : "Betrieb eingestellt (5)" },
  ];
}
