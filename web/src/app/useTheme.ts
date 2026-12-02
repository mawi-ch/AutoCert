import { useCallback, useEffect, useState } from "react";

const STORAGE_KEY = "autocert_theme";

/** Hell/Dunkel-Modus: gespeicherte Auswahl, sonst dunkel. Setzt die `dark`-Klasse am <html>-Element. */
export function useTheme() {
  const [dark, setDark] = useState<boolean>(() => {
    const saved = localStorage.getItem(STORAGE_KEY);
    return saved ? saved === "dark" : true;
  });

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem(STORAGE_KEY, dark ? "dark" : "light");
  }, [dark]);

  const toggle = useCallback(() => setDark((d) => !d), []);
  return { dark, toggle };
}
