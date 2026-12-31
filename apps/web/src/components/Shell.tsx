import { useQuery } from "@tanstack/react-query";
import { BookOpenText, ChartNoAxesCombined, ChevronDown, CloudOff, Cloud, GraduationCap, HeartPulse, Languages, LayoutDashboard, LifeBuoy, ListTree, LogOut, type LucideIcon, Menu, Moon, PanelLeftClose, PanelLeftOpen, Search, Server, Settings, ShieldHalf, Sun, Wrench } from "lucide-react";
import { type FormEvent, type ReactNode, useEffect, useRef, useState } from "react";
import { Link, NavLink, useLocation, useNavigate } from "react-router-dom";
import { MicrosoftReturn } from "./FetchCases";
import { api, type Schemas } from "../lib/api";
import { dateTime } from "../lib/format";
import { useCode, useI18n } from "../lib/i18n";
import { useSession } from "../lib/session";
import { Button, cx } from "./ui";

export const PLANNED: { key: string; icon: LucideIcon }[] = [
  { key: "patch", icon: Wrench }, { key: "infrastructure", icon: Server }, { key: "dr_bcm", icon: LifeBuoy },
  { key: "knowledge", icon: BookOpenText }, { key: "executive", icon: ChartNoAxesCombined },
];

export function useTheme() {
  const [theme, set] = useState(() => document.documentElement.dataset.theme ?? "dark");
  useEffect(() => {
    const on = () => set(document.documentElement.dataset.theme ?? "dark");
    window.addEventListener("theme", on);
    return () => window.removeEventListener("theme", on);
  }, []);
  return [theme, (v: string) => {
    document.documentElement.dataset.theme = v;
    try { localStorage.setItem("infrapilot.theme", v); } catch { /* depolama kapalı */ }
    window.dispatchEvent(new Event("theme"));
  }] as const;
}

const link = "flex min-h-9 shrink-0 items-center gap-2.5 rounded-control px-2.5 whitespace-nowrap -outline-offset-2";

function Nav({ mini, onNavigate }: { mini?: boolean; onNavigate?: () => void }) {
  const { t } = useI18n();
  const sub = ({ isActive }: { isActive: boolean }) => cx(link, isActive ? "bg-accent-soft font-medium text-ink" : "text-dim hover:bg-raised hover:text-ink");
  const label = (s: string) => <span className={mini ? "sr-only" : "min-w-0 flex-1 truncate"}>{s}</span>;
  return (
    <nav aria-label={t("nav.main")} className="flex flex-1 flex-col gap-1 overflow-y-auto p-3" onClick={(e) => (e.target as HTMLElement).closest("a") && onNavigate?.()}>
      <div className={cx(link, "font-semibold")}><ShieldHalf size={18} className="shrink-0 text-accent" aria-hidden />{label(t("module.soc"))}</div>
      <div className={cx("mb-3 flex flex-col gap-0.5", !mini && "ml-[18px] border-l border-line pl-2.5")}>
        <NavLink end to="/soc" className={sub} title={mini ? t("nav.overview") : undefined}><LayoutDashboard size={17} aria-hidden className="shrink-0" />{label(t("nav.overview"))}</NavLink>
        <NavLink to="/soc/incidents" className={sub} title={mini ? t("nav.incidents") : undefined}><ListTree size={17} aria-hidden className="shrink-0" />{label(t("nav.incidents"))}</NavLink>
        <NavLink to="/soc/learning" className={sub} title={mini ? t("nav.learning") : undefined}><GraduationCap size={17} aria-hidden className="shrink-0" />{label(t("nav.learning"))}</NavLink>
      </div>
      {PLANNED.map(({ key, icon: Icon }) => (
        <NavLink key={key} to={`/modules/${key}`} className={sub} title={mini ? `${t(`module.${key}`)} (${t("module.planned")})` : undefined}>
          <Icon size={17} aria-hidden className="shrink-0" /><span className={mini ? "sr-only" : "min-w-0 flex-1 leading-[18px] whitespace-normal"}>{t(`module.${key}`)}</span>
          <span className={mini ? "sr-only" : "shrink-0 text-[12px] text-dim"}>{t("module.planned")}</span>
        </NavLink>
      ))}
      <div className="mt-auto pt-3"><NavLink to="/settings" className={sub} title={mini ? t("nav.settings") : undefined}><Settings size={17} aria-hidden className="shrink-0" />{label(t("nav.settings"))}</NavLink></div>
    </nav>
  );
}

export function useSources() {
  return useQuery({ queryKey: ["sources"], queryFn: () => api<Schemas["SourceOut"][]>("/soc/sources"), refetchInterval: 30_000 });
}

function Health() {
  const { t, lang } = useI18n();
  const code = useCode();
  const { data } = useSources();
  const src = data?.find((s) => s.enabled && s.health !== "not_configured") ?? data?.[0];
  if (!src) return null;
  const bad = src.health !== "connected";
  return (
    <Link to="/settings/connections" className="hidden h-9 items-center gap-2 rounded-control px-2.5 whitespace-nowrap text-dim hover:bg-raised hover:text-ink md:flex"
      title={src.last_success_at ? t("health.lastSync", { at: dateTime(src.last_success_at, lang) }) : undefined}>
      {bad ? <CloudOff size={16} className="text-danger-ink" aria-hidden /> : <Cloud size={16} className="text-ok" aria-hidden />}
      <span className="hidden 2xl:inline">{src.kind === "mock" ? t("health.synthetic") : src.name}:</span> {code("health", src.health)}
    </Link>
  );
}

function Profile() {
  const { me, logout } = useSession();
  const { t } = useI18n();
  const code = useCode();
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const close = (e: MouseEvent) => !box.current?.contains(e.target as Node) && setOpen(false);
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, []);
  return (
    <div ref={box} className="relative" onKeyDown={(e) => e.key === "Escape" && setOpen(false)}>
      <Button variant="ghost" aria-expanded={open} onClick={() => setOpen(!open)} aria-label={`${me!.name}, ${code("role", me!.role)}`}>
        <span className="grid size-6 place-items-center rounded-full bg-accent-soft text-[12px] font-semibold text-ink" aria-hidden>{me!.name.split(" ").map((x) => x[0]).slice(0, 2).join("")}</span>
        <span className="hidden max-w-40 truncate xl:inline">{me!.name}</span><ChevronDown size={14} aria-hidden />
      </Button>
      {open && (
        <div className="absolute right-0 z-40 mt-1 w-60 rounded-panel border border-line bg-raised p-2 shadow-(--shadow)">
          <div className="px-2.5 py-2"><p className="font-medium">{me!.name}</p><p className="text-dim">{code("role", me!.role)}, {me!.organization}</p></div>
          <Button variant="ghost" className="w-full justify-start" onClick={logout}><LogOut size={16} aria-hidden />{t("auth.logout")}</Button>
        </div>
      )}
    </div>
  );
}

/** Uygulama yeniden kurulduğunda açık kalan sekme eski kodu çalıştırır; bunu söyler ama yarım kalan yazıyı silmemek için kendiliğinden yenilemez. */
function Outdated() {
  const { t } = useI18n();
  const [old, setOld] = useState(false);
  useEffect(() => {
    const mine = document.querySelector<HTMLScriptElement>('script[type=module][src*="/assets/"]')?.getAttribute("src");
    if (!mine) return;
    const check = () => {
      if (document.visibilityState !== "visible") return;
      fetch("/index.html", { cache: "no-store" }).then(async (r) => { if (r.ok) { const html = await r.text(); setOld(html.includes("/assets/") && !html.includes(mine)); } }).catch(() => {});
    };
    const timer = setInterval(check, 60_000);
    window.addEventListener("focus", check);
    document.addEventListener("visibilitychange", check);
    return () => { clearInterval(timer); window.removeEventListener("focus", check); document.removeEventListener("visibilitychange", check); };
  }, []);
  if (!old) return null;
  return <div role="status" className="flex flex-wrap items-center justify-center gap-x-4 gap-y-2 border-b border-warn/60 bg-warn/10 px-4 py-2"><span>{t("app.outdated")}</span><Button small onClick={() => location.reload()}>{t("app.reload")}</Button></div>;
}

export function Shell({ children }: { children: ReactNode }) {
  const { t, lang, setLang } = useI18n();
  const { me } = useSession();
  const [theme, setTheme] = useTheme();
  const [mini, setMini] = useState(false);
  const [drawer, setDrawer] = useState(false);
  const [q, setQ] = useState("");
  const nav = useNavigate();
  const loc = useLocation();
  const main = useRef<HTMLElement>(null);
  const first = useRef(true);
  useEffect(() => {
    if (first.current) { first.current = false; return; }
    window.scrollTo(0, 0);
    main.current?.focus({ preventScroll: true });
  }, [loc.pathname]);
  const search = (e: FormEvent) => { e.preventDefault(); nav(`/soc/incidents${q.trim() ? `?q=${encodeURIComponent(q.trim())}` : ""}`); };
  const planned = PLANNED.find((p) => loc.pathname === `/modules/${p.key}`);
  const brand = <Link to="/soc" className="flex h-14 shrink-0 items-center gap-2.5 px-5 text-[15px] font-semibold"><HeartPulse size={19} className="shrink-0 text-accent" aria-hidden /><span className={mini ? "lg:sr-only" : ""}>InfraPilot AI</span></Link>;

  return (
    <div className="flex min-h-dvh">
      <MicrosoftReturn />
      <a href="#main" className="sr-only z-50 rounded-control bg-accent px-3 py-2 text-on-accent focus:not-sr-only focus:fixed focus:top-2 focus:left-2">{t("nav.skip")}</a>
      <aside className={cx("sticky top-0 hidden h-dvh shrink-0 flex-col border-r border-line bg-panel lg:flex", mini ? "w-[64px]" : "w-[244px]")}>
        {brand}<Nav mini={mini} />
        <Button variant="ghost" className={cx("m-3", mini ? "" : "justify-start")} onClick={() => setMini(!mini)} aria-label={t(mini ? "nav.expand" : "nav.collapse")}>
          {mini ? <PanelLeftOpen size={17} aria-hidden /> : <><PanelLeftClose size={17} aria-hidden />{t("nav.collapse")}</>}
        </Button>
      </aside>
      {drawer && (
        <div className="fixed inset-0 z-40 lg:hidden" onKeyDown={(e) => e.key === "Escape" && setDrawer(false)}>
          <button type="button" aria-label={t("common.close")} className="absolute inset-0 bg-black/60" onClick={() => setDrawer(false)} />
          <aside className="relative flex h-full w-[272px] flex-col bg-panel shadow-(--shadow)">{brand}<Nav onNavigate={() => setDrawer(false)} /></aside>
        </div>
      )}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center gap-1.5 border-b border-line bg-panel px-3 sm:px-5">
          <Button variant="ghost" className="lg:hidden" onClick={() => setDrawer(true)} aria-label={t("nav.open")}><Menu size={18} aria-hidden /></Button>
          <span className="mr-2 hidden font-medium whitespace-nowrap xl:inline">{planned ? t(`module.${planned.key}`) : t("module.soc")}</span>
          <form role="search" onSubmit={search} className="relative mr-auto w-full max-w-sm min-w-0">
            <Search size={15} className="absolute top-2.5 left-3 text-dim" aria-hidden />
            <input type="search" aria-label={t("search.label")} placeholder={t("search.placeholder")} value={q} onChange={(e) => setQ(e.target.value)} className="field pl-9" />
          </form>
          {me!.is_demo && <span className="hidden rounded-control border border-warn/60 bg-warn/10 px-2.5 py-1 whitespace-nowrap sm:inline" title={t("demo.hint")}>{t("demo.badge")}</span>}
          <Health />
          <Button variant="ghost" onClick={() => setLang(lang === "tr" ? "en" : "tr")} aria-label={t("prefs.switchLang")}><Languages size={16} aria-hidden /><span className="hidden sm:inline">{lang.toUpperCase()}</span></Button>
          <Button variant="ghost" onClick={() => setTheme(theme === "dark" ? "light" : "dark")} aria-label={t(theme === "dark" ? "prefs.toLight" : "prefs.toDark")}>{theme === "dark" ? <Sun size={17} aria-hidden /> : <Moon size={17} aria-hidden />}</Button>
          <Profile />
        </header>
        <Outdated />
        <main id="main" ref={main} tabIndex={-1} className="mx-auto w-full max-w-[1560px] flex-1 p-4 outline-none sm:p-6">{children}</main>
      </div>
    </div>
  );
}

export function PageTitle({ title, children }: { title: string; children?: ReactNode }) {
  return <div className="mb-5 flex flex-wrap items-center justify-between gap-3"><h1 className="text-[22px] leading-7 font-semibold tracking-tight">{title}</h1><div className="flex flex-wrap items-center gap-2">{children}</div></div>;
}
