import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { detectLang, persistLang, translate } from "./translate";
import type { Lang, MessageKey, MessageParams } from "./types";

export type TFunction = (key: MessageKey, params?: MessageParams) => string;

interface I18nValue {
  lang: Lang;
  setLang: (lang: Lang) => void;
  t: TFunction;
}

// Sprache auch ausserhalb von React verfügbar machen (z. B. Accept-Language-Header in api.ts).
let activeLang: Lang = detectLang();
export function currentLang(): Lang {
  return activeLang;
}

const I18nContext = createContext<I18nValue>({
  lang: activeLang,
  setLang: () => undefined,
  t: (key, params) => translate(activeLang, key, params),
});

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(activeLang);

  const setLang = useCallback((next: Lang) => {
    activeLang = next;
    persistLang(next);
    setLangState(next);
  }, []);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const value = useMemo<I18nValue>(
    () => ({ lang, setLang, t: (key, params) => translate(lang, key, params) }),
    [lang, setLang]
  );
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

/** `const { t, lang, setLang } = useI18n();` – `t("pki.createRootCa")` bzw. `t("key", { name })`. */
export function useI18n(): I18nValue {
  return useContext(I18nContext);
}
