import { createContext, type ReactNode, useContext, useEffect, useMemo, useState } from "react";
import { messages } from "./messages";

export type Lang = "tr" | "en";
type Vars = Record<string, string | number>;
export type T = (key: string, vars?: Vars) => string;

export function translate(lang: Lang, key: string, vars?: Vars): string {
  const pair = messages[key];
  const text = pair ? pair[lang === "tr" ? 0 : 1] : key;
  return vars ? text.replace(/\{(\w+)\}/g, (_, k) => String(vars[k] ?? "")) : text;
}

const Ctx = createContext<{ lang: Lang; setLang: (l: Lang) => void; t: T }>({ lang: "tr", setLang: () => {}, t: (k, v) => translate("tr", k, v) });

const read = (): Lang => {
  try { return localStorage.getItem("infrapilot.lang") === "en" ? "en" : "tr"; } catch { return "tr"; }
};

export function I18nProvider({ children, initial }: { children: ReactNode; initial?: Lang }) {
  const [lang, setLang] = useState<Lang>(initial ?? read);
  useEffect(() => {
    document.documentElement.lang = lang;
    try { localStorage.setItem("infrapilot.lang", lang); } catch { /* depolama kapalı */ }
  }, [lang]);
  const value = useMemo(() => ({ lang, setLang, t: ((k, v) => translate(lang, k, v)) as T }), [lang]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}
export const useI18n = () => useContext(Ctx);
/** Sunucudan gelen kod için çeviri; tanımsızsa kodun kendisi gösterilir. */
export const useCode = () => {
  const { t } = useI18n();
  return (group: string, code: string | null | undefined) => {
    if (!code) return "";
    const key = `${group}.${code}`;
    return messages[key] ? t(key) : code;
  };
};
