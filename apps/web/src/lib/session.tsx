import { useQueryClient } from "@tanstack/react-query";
import { createContext, type ReactNode, useCallback, useContext, useEffect, useState } from "react";
import { api, type Me, setCsrf } from "./api";

type State = { me: Me | null; loading: boolean; can: (p: string) => boolean; set: (m: Me | null) => void; logout: () => Promise<void> };
const Ctx = createContext<State>({ me: null, loading: true, can: () => false, set: () => {}, logout: async () => {} });

export function SessionProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [loading, setLoading] = useState(true);
  const qc = useQueryClient();
  const set = useCallback((m: Me | null) => {
    setCsrf(m?.csrf_token ?? "");
    qc.clear(); // önceki kullanıcının verisi bellekte kalmasın
    setMe(m);
  }, [qc]);
  useEffect(() => {
    api<Me>("/auth/me").then(set).catch(() => {}).finally(() => setLoading(false));
    const expired = () => set(null);
    window.addEventListener("session-expired", expired);
    return () => window.removeEventListener("session-expired", expired);
  }, [set]);
  const logout = async () => {
    try { await api("/auth/logout", { method: "POST" }); } finally { set(null); }
  };
  return <Ctx.Provider value={{ me, loading, can: (p) => !!me?.permissions.includes(p), set, logout }}>{children}</Ctx.Provider>;
}
export const useSession = () => useContext(Ctx);
