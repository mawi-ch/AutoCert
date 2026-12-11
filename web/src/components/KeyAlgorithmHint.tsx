import { useI18n } from "../i18n";

// Microsoft services with known ECDSA problems (smart card/KDC logon, NPS/PEAP, Exchange hybrid).
const RSA_PROFILES = ["domain_controller", "nps_radius", "exchange_mail"];

/** Compatibility hint for the selected key algorithm (optionally a profile and CA chain hint). */
export function KeyAlgorithmHint({ alg, profile, ca = false }: { alg: string; profile?: string; ca?: boolean }) {
  const { t } = useI18n();
  const text: Record<string, string> = {
    "ECDSA-P256": t("common.algHintP256"),
    "ECDSA-P384": t("common.algHintP384"),
    "Ed25519": t("common.algHintEd25519"),
    "RSA-2048": t("common.algHintRsa2048"),
    "RSA-4096": t("common.algHintRsa4096"),
  };
  const ecdsaOnRsaProfile = (alg.startsWith("ECDSA") || alg === "Ed25519") && profile !== undefined && RSA_PROFILES.includes(profile);
  return (
    <div role="note" className="col-span-full text-[11px] leading-snug text-slate-500 dark:text-slate-400 space-y-1">
      {text[alg] && <p>{text[alg]}</p>}
      {ecdsaOnRsaProfile && <p className="text-amber-700 dark:text-amber-300">{t("common.algHintProfileRsa")}</p>}
      {ca && <p>{t("common.algHintChain")}</p>}
    </div>
  );
}
