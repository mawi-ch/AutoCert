import type { TFunction } from "../../i18n";

/** RFC 5280 revocation reasons supported by AutoCert (value = CRLReason code). */
export function revokeReasonOptions(t: TFunction): { value: string; label: string }[] {
  return [
    { value: "0", label: t("pki.reasonUnspecified") },
    { value: "1", label: t("pki.reasonKeyCompromise") },
    { value: "4", label: t("pki.reasonSuperseded") },
    { value: "5", label: t("pki.reasonCessation") },
  ];
}
