import { useQueryClient } from "@tanstack/react-query";
import { createContext, type ReactNode, useCallback, useContext, useEffect, useState } from "react";
import { useToast } from "../components/ui";
import { api, type Me, setSession, syncSession } from "./api";
import { useI18n } from "./i18n";

type State = { me: Me | null; loading: boolean; can: (p: string) => boolean; set: (m: Me | null) => void; logout: () => Promise<void> };
const Ctx = createContext<State>({ me: null, loading: true, can: () => false, set: () => {}, logout: async () => {} });

export function SessionProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [loading, setLoading] = useState(true);
  const qc = useQueryClient();
  const toast = useToast();
  const { t } = useI18n();
  const set = useCallback((m: Me | null) => {
    setSession(m);
    qc.clear(); // önceki kullanıcının verisi bellekte kalmasın
    setMe(m);
  }, [qc]);
  useEffect(() => {
    api<Me>("/auth/me").then(set).catch(() => {}).finally(() => setLoading(false));
    const expired = () => set(null);
    window.addEventListener("session-expired", expired);
    return () => window.removeEventListener("session-expired", expired);
  }, [set]);
  useEffect(() => {
    const changed = (e: Event) => {
      const d = (e as CustomEvent<{ me: Me; byAction: boolean }>).detail;
      set(d.me);
      toast(t(d.byAction ? "session.changed" : "session.switched", { name: d.me.name }), "error");
    };
    const check = () => { if (document.visibilityState === "visible") void syncSession(); };
    window.addEventListener("session-changed", changed);
    window.addEventListener("focus", check);
    document.addEventListener("visibilitychange", check);
    return () => { window.removeEventListener("session-changed", changed); window.removeEventListener("focus", check); document.removeEventListener("visibilitychange", check); };
  }, [set, toast, t]);
  const logout = async () => {
    try { await api("/auth/logout", { method: "POST" }); } finally { set(null); }
  };
  return <Ctx.Provider value={{ me, loading, can: (p) => !!me?.permissions.includes(p), set, logout }}>{children}</Ctx.Provider>;
}
export const useSession = () => useContext(Ctx);
