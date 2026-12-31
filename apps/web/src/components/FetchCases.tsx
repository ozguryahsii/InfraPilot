import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { DownloadCloud, LogIn } from "lucide-react";
import { useEffect } from "react";
import { useLocation, useSearchParams } from "react-router-dom";
import { api, ApiError, type Schemas } from "../lib/api";
import { useCode, useI18n } from "../lib/i18n";
import { useSession } from "../lib/session";
import { useSources } from "./Shell";
import { Button, useErrorText, useToast } from "./ui";

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

type Ms = "onedrive" | "copilot";
const PATHS: Record<Ms, string> = { onedrive: "/onedrive", copilot: "/ai/copilot" };

/** Kullanıcının kendi Microsoft oturumuyla çalışan bağlantının (OneDrive ya da Copilot) durumu ve işlemleri. */
function useMicrosoft<T>(kind: Ms, refetchInterval?: number) {
  const { t } = useI18n();
  const toast = useToast();
  const err = useErrorText();
  const qc = useQueryClient();
  const { pathname } = useLocation();
  const state = useQuery({ queryKey: [kind], refetchInterval, queryFn: () => api<T>(PATHS[kind]) }).data;
  const connect = useMutation({
    mutationFn: () => api<Schemas["SignInUrl"]>(`${PATHS[kind]}/login`, { method: "POST", body: { back: pathname === "/settings" ? "/settings/connections" : pathname } }),
    onSuccess: (x) => location.assign(x.url), onError: (e) => toast(err(e), "error"),
  });
  const leave = useMutation({ mutationFn: () => api(`${PATHS[kind]}/logout`, { method: "POST" }), onSuccess: () => toast(t(`${kind}.left`)), onError: (e) => toast(err(e), "error"), onSettled: () => qc.invalidateQueries({ queryKey: [kind] }) });
  return { state, connect, leave };
}
export const useOneDrive = () => useMicrosoft<Schemas["OneDriveStatus"]>("onedrive");
export const useCopilot = () => useMicrosoft<Schemas["CopilotStatus"]>("copilot", 30_000);

/** Microsoft'tan dönüşte sonucu bir kez söyler ve adresi temizler. */
export function MicrosoftReturn() {
  const { t } = useI18n();
  const toast = useToast();
  const [sp, setSp] = useSearchParams();
  const kind: Ms = sp.has("copilot") ? "copilot" : "onedrive";
  const result = sp.get(kind);
  useEffect(() => {
    if (!result) return;
    const known = ["ok", "cancelled", "wrong_account", "no_consent", "too_broad"].includes(result);
    toast(t(`${kind}.signin.${known ? result : "failed"}`), result === "ok" ? "ok" : "error");
    const n = new URLSearchParams(location.search);
    n.delete(kind);
    setSp(n, { replace: true });
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [result]);
  return null;
}

/** Bağlı kaynakları şimdi eşitler ve iş bitene kadar bekleyip sonucu söyler. */
export function FetchCases() {
  const { t } = useI18n();
  const { can } = useSession();
  const code = useCode();
  const toast = useToast();
  const err = useErrorText();
  const qc = useQueryClient();
  const { state: od, connect } = useOneDrive();
  const sources = (useSources().data ?? []).filter((s) => s.enabled && (s.kind === "graph" && od?.delegated ? true : s.health !== "not_configured"));
  const signin = !!od?.delegated && !od.signed_in && sources.some((s) => s.kind === "graph");
  const run = useMutation({
    mutationFn: async () => {
      const started = await Promise.all(sources.map((s) => api<Schemas["JobRef"]>(`/soc/sources/${s.id}/sync`, { method: "POST" })));
      const ids = started.flatMap((r) => r.job_id ?? []);
      let found = 0;
      for (let i = 0; i < 40; i++) {
        await wait(750);
        const jobs = (await api<Schemas["JobPage"]>("/soc/jobs?kind=sync&page_size=20")).items;
        const mine = jobs.filter((j) => ids.includes(j.id));
        const failed = mine.find((j) => ["failed", "retry_wait"].includes(j.state));
        if (failed) throw new ApiError(409, code("err", failed.last_error_code ?? "INTERNAL_ERROR"));
        found = mine.reduce((n, j) => n + (j.new_items ?? 0), 0);
        if (ids.length ? mine.length === ids.length && mine.every((j) => j.state === "done") : !jobs.some((j) => ["queued", "running"].includes(j.state))) return found;
      }
      return null;
    },
    onSuccess: async (n) => {
      toast(n === null ? t("fetch.slow") : n ? t("fetch.found", { n }) : t("fetch.none"));
      if (n) await wait(1500); // bildirimler ayrı işlerle okunur
    },
    onError: (e) => toast(err(e), "error"),
    onSettled: () => ["incidents", "metrics", "sources", "onedrive"].forEach((k) => qc.invalidateQueries({ queryKey: [k] })),
  });
  if (!can("job:retry") || !sources.length) return null;
  if (signin) return <Button variant="primary" onClick={() => connect.mutate()} busy={connect.isPending}><LogIn size={15} aria-hidden />{t("onedrive.connect")}</Button>;
  return <Button variant="primary" onClick={() => run.mutate()} busy={run.isPending}><DownloadCloud size={15} aria-hidden className={run.isPending ? "hidden" : ""} />{t("fetch.button")}</Button>;
}
