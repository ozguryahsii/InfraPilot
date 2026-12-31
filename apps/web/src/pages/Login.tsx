import { useMutation, useQuery } from "@tanstack/react-query";
import { HeartPulse, KeyRound } from "lucide-react";
import { Button, ErrorState, Loading, useErrorText } from "../components/ui";
import { api, type Me, type Schemas } from "../lib/api";
import { useI18n } from "../lib/i18n";
import { useSession } from "../lib/session";

export function Login() {
  const { t, lang, setLang } = useI18n();
  const { set } = useSession();
  const err = useErrorText();
  const cfg = useQuery({ queryKey: ["auth-config"], queryFn: () => api<Schemas["AuthConfig"]>("/auth/config") });
  const login = useMutation({ mutationFn: (id: string) => api<Me>("/auth/demo-login", { method: "POST", body: { user_id: id } }), onSuccess: set });
  return (
    <main className="grid min-h-dvh place-items-center p-4">
      <div className="w-full max-w-lg">
        <div className="mb-6 flex items-center justify-between">
          <h1 className="flex items-center gap-2.5 text-xl font-semibold"><HeartPulse className="text-accent" aria-hidden />{t("auth.title")}</h1>
          <Button variant="ghost" small onClick={() => setLang(lang === "tr" ? "en" : "tr")}>{t("prefs.switchLang")}</Button>
        </div>
        {cfg.isPending ? <Loading rows={4} /> : cfg.isError ? <ErrorState error={cfg.error} retry={cfg.refetch} /> : cfg.data.mode === "demo" ? (
          <>
            <p className="mb-4 text-dim">{t("auth.demoIntro")}</p>
            <ul className="divide-y divide-line overflow-hidden rounded-panel border border-line bg-panel">
              {cfg.data.demo_users.map((u) => (
                <li key={u.id}>
                  <button type="button" disabled={login.isPending} onClick={() => login.mutate(u.id)} className="w-full px-4 py-3.5 text-left -outline-offset-2 hover:bg-raised disabled:opacity-60">
                    <span className="flex flex-wrap items-center gap-x-3 font-medium">{u.name}
                      {u.raw_access && <span className="inline-flex items-center gap-1 text-[13px] font-normal text-dim"><KeyRound size={13} aria-hidden />{t("auth.raw")}</span>}
                    </span>
                    <span className="text-dim">{t(`role.${u.role}.desc`)}</span>
                  </button>
                </li>
              ))}
            </ul>
            {login.isError && <p role="alert" className="mt-3 text-danger-ink">{err(login.error)}</p>}
          </>
        ) : (
          <div className="rounded-panel border border-line bg-panel p-5">
            <p className="mb-4 text-dim">{t("auth.oidcIntro")}</p>
            <a href="/api/v1/auth/oidc/login" className="inline-flex h-10 items-center rounded-control bg-accent px-4 font-medium text-on-accent">{t("auth.oidc")}</a>
          </div>
        )}
      </div>
    </main>
  );
}
