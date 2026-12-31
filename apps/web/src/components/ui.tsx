import { AlertTriangle, Check, ChevronLeft, ChevronRight, Copy, Info, Loader2, RotateCw, X } from "lucide-react";
import { type ButtonHTMLAttributes, createContext, type ReactNode, useCallback, useContext, useEffect, useId, useRef, useState } from "react";
import { ApiError } from "../lib/api";
import { useI18n } from "../lib/i18n";

export const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(" ");

const VARIANT = {
  primary: "bg-accent text-on-accent hover:brightness-110 font-medium",
  default: "border border-line bg-raised text-ink hover:border-dim",
  ghost: "text-dim hover:bg-raised hover:text-ink",
  danger: "border border-danger/60 text-danger-ink hover:bg-danger/10",
};
export function Button({ variant = "default", busy, small, className, children, ...p }: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: keyof typeof VARIANT; busy?: boolean; small?: boolean;
}) {
  return (
    <button type="button" {...p} disabled={p.disabled || busy} aria-busy={busy || undefined}
      className={cx("inline-flex shrink-0 items-center justify-center gap-2 rounded-control whitespace-nowrap transition-[background,border-color,filter] disabled:opacity-50",
        small ? "h-8 px-2.5 text-[13px]" : "h-9 px-3.5", VARIANT[variant], className)}>
      {busy && <Loader2 size={15} className="animate-spin" aria-hidden />}
      {children}
    </button>
  );
}

export function Panel({ title, actions, children, className, flush }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; flush?: boolean }) {
  const id = useId();
  return (
    <section aria-labelledby={title ? id : undefined} className={cx("min-w-0 rounded-panel border border-line bg-panel", className)}>
      {title && (
        <header className="flex min-h-12 flex-wrap items-center justify-between gap-2 px-4 pt-3 pb-1">
          <h2 id={id} className="text-[15px] font-semibold">{title}</h2>
          {actions}
        </header>
      )}
      <div className={flush ? "" : "p-4 pt-2"}>{children}</div>
    </section>
  );
}

export const Skeleton = ({ className = "h-4 w-full" }: { className?: string }) => <div className={cx("skeleton rounded-md bg-raised", className)} aria-hidden />;
export function Loading({ rows = 5 }: { rows?: number }) {
  const { t } = useI18n();
  return <div role="status" aria-label={t("common.loading")} className="space-y-3 p-4">{Array.from({ length: rows }, (_, i) => <Skeleton key={i} className="h-7 w-full" />)}</div>;
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return <div className="px-4 py-10 text-center"><p className="font-medium">{title}</p>{children && <div className="mx-auto mt-1 max-w-md text-dim">{children}</div>}</div>;
}

export function useErrorText() {
  const { t } = useI18n();
  return (e: unknown) => (e instanceof ApiError ? (e.message === "NETWORK" ? t("error.network") : e.status >= 500 ? t("error.server") : e.message) : t("error.server"));
}
export function ErrorState({ error, retry }: { error: unknown; retry?: () => void }) {
  const { t } = useI18n();
  const text = useErrorText();
  return (
    <div role="alert" className="flex flex-wrap items-center gap-3 rounded-control border border-danger/50 bg-danger/10 p-3">
      <AlertTriangle size={18} className="shrink-0 text-danger-ink" aria-hidden />
      <p className="min-w-0 flex-1">{text(error)}</p>
      {retry && <Button small onClick={retry}><RotateCw size={14} aria-hidden />{t("common.retry")}</Button>}
    </div>
  );
}

export function Notice({ tone = "info", children, action }: { tone?: "info" | "warn" | "danger"; children: ReactNode; action?: ReactNode }) {
  const Icon = tone === "info" ? Info : AlertTriangle;
  return (
    <div className={cx("flex items-start gap-3 rounded-control border p-3", tone === "info" ? "border-line bg-raised" : tone === "warn" ? "border-warn/50 bg-warn/10" : "border-danger/50 bg-danger/10")}>
      <Icon size={17} className={cx("mt-0.5 shrink-0", tone === "danger" ? "text-danger-ink" : "text-dim")} aria-hidden />
      <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">{children}</div>
      {action}
    </div>
  );
}

export function Tip({ text, children }: { text: string; children?: ReactNode }) {
  const id = useId();
  const [open, setOpen] = useState(false);
  return (
    <span className="relative inline-flex" onMouseEnter={() => setOpen(true)} onMouseLeave={() => setOpen(false)}>
      <button type="button" aria-describedby={open ? id : undefined} aria-label={children ? undefined : text} className="rounded text-dim hover:text-ink"
        onFocus={() => setOpen(true)} onBlur={() => setOpen(false)} onKeyDown={(e) => e.key === "Escape" && setOpen(false)}>
        {children ?? <Info size={14} aria-hidden />}
      </button>
      {open && <span role="tooltip" id={id} className="absolute top-full right-0 z-40 mt-1.5 w-60 rounded-control border border-line bg-raised p-2.5 text-left text-[13px] font-normal text-ink shadow-(--shadow)">{text}</span>}
    </span>
  );
}

export function Dialog({ title, onClose, children, side }: { title: string; onClose: () => void; children: ReactNode; side?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  const { t } = useI18n();
  useEffect(() => {
    const d = ref.current;
    if (d && !d.open) d.showModal?.();
    return () => d?.close?.();
  }, []);
  return (
    <dialog ref={ref} aria-labelledby={id} onCancel={(e) => { e.preventDefault(); onClose(); }} onClick={(e) => e.target === ref.current && onClose()}
      className={cx("bg-panel text-ink backdrop:bg-black/60", side ? "m-0 ml-auto h-dvh max-h-none w-full max-w-lg border-l border-line" : "m-auto w-[calc(100%-2rem)] max-w-xl rounded-panel border border-line")}>
      <div className="flex max-h-[inherit] flex-col">
        <header className="sticky top-0 flex items-center justify-between gap-3 border-b border-line bg-panel px-5 py-3">
          <h2 id={id} className="text-base font-semibold">{title}</h2>
          <Button variant="ghost" small onClick={onClose} aria-label={t("common.close")}><X size={17} aria-hidden /></Button>
        </header>
        <div className="p-5">{children}</div>
      </div>
    </dialog>
  );
}

export function Tabs({ tabs, value, onChange, label }: { tabs: { id: string; label: string; count?: number }[]; value: string; onChange: (id: string) => void; label: string }) {
  const refs = useRef<Record<string, HTMLButtonElement | null>>({});
  const move = (d: number) => {
    const next = tabs[(tabs.findIndex((x) => x.id === value) + d + tabs.length) % tabs.length].id;
    onChange(next);
    refs.current[next]?.focus();
  };
  return (
    <div role="tablist" aria-label={label} className="flex gap-1 overflow-x-auto overflow-y-hidden border-b border-line"
      onKeyDown={(e) => { if (e.key === "ArrowRight") move(1); if (e.key === "ArrowLeft") move(-1); }}>
      {tabs.map((x) => (
        <button key={x.id} ref={(el) => { refs.current[x.id] = el; }} role="tab" type="button" id={`tab-${x.id}`} aria-selected={x.id === value} aria-controls="tabpanel"
          tabIndex={x.id === value ? 0 : -1} onClick={() => onChange(x.id)}
          className={cx("-mb-px h-10 shrink-0 border-b-2 px-3 whitespace-nowrap -outline-offset-2", x.id === value ? "border-accent font-medium text-ink" : "border-transparent text-dim hover:text-ink")}>
          {x.label}{x.count ? <span className="ml-1.5 text-dim">{x.count}</span> : null}
        </button>
      ))}
    </div>
  );
}

export function Pagination({ page, size, total, onPage, onSize }: { page: number; size: number; total: number; onPage: (p: number) => void; onSize?: (s: number) => void }) {
  const { t } = useI18n();
  const pages = Math.max(1, Math.ceil(total / size));
  return (
    <nav aria-label={t("common.pagination")} className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-2.5 text-dim">
      <span>{t("common.showing", { from: total ? (page - 1) * size + 1 : 0, to: Math.min(page * size, total), total })}</span>
      <div className="flex items-center gap-2">
        {onSize && (
          <label className="flex items-center gap-2">{t("common.pageSize")}
            <select className="h-8 rounded-control border border-line bg-bg px-2 text-ink" value={size} onChange={(e) => onSize(+e.target.value)}>{[10, 20, 50, 100].map((n) => <option key={n}>{n}</option>)}</select>
          </label>
        )}
        <Button small aria-label={t("common.prev")} disabled={page <= 1} onClick={() => onPage(page - 1)}><ChevronLeft size={16} aria-hidden /></Button>
        <span className="min-w-14 text-center text-ink">{page} / {pages}</span>
        <Button small aria-label={t("common.next")} disabled={page >= pages} onClick={() => onPage(page + 1)}><ChevronRight size={16} aria-hidden /></Button>
      </div>
    </nav>
  );
}

export function CopyButton({ text, label }: { text: string; label: string }) {
  const { t } = useI18n();
  const toast = useToast();
  const [ok, setOk] = useState(false);
  return (
    <Button small onClick={async () => {
      try {
        await navigator.clipboard.writeText(text);
        setOk(true);
        toast(t("common.copied"));
        setTimeout(() => setOk(false), 1500);
      } catch { toast(t("common.copyFailed"), "error"); }
    }}>{ok ? <Check size={14} aria-hidden /> : <Copy size={14} aria-hidden />}{label}</Button>
  );
}

type Toast = { id: number; text: string; tone: "ok" | "error" };
const ToastCtx = createContext<(text: string, tone?: Toast["tone"]) => void>(() => {});
export const useToast = () => useContext(ToastCtx);
export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Toast[]>([]);
  const push = useCallback((text: string, tone: Toast["tone"] = "ok") => {
    const id = Date.now() + Math.random();
    setItems((x) => [...x.slice(-3), { id, text, tone }]);
    setTimeout(() => setItems((x) => x.filter((i) => i.id !== id)), tone === "ok" ? 5000 : 9000);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div aria-live="polite" className="pointer-events-none fixed right-4 bottom-4 z-50 flex w-80 max-w-[calc(100vw-2rem)] flex-col gap-2">
        {items.map((i) => (
          <div key={i.id} className="flex items-center gap-2.5 rounded-control border border-line bg-raised p-3 shadow-(--shadow)">
            {i.tone === "ok" ? <Check size={16} className="shrink-0 text-ok" aria-hidden /> : <AlertTriangle size={16} className="shrink-0 text-danger-ink" aria-hidden />}
            <span className="min-w-0 [overflow-wrap:anywhere]">{i.text}</span>
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

export const Th = ({ children, className }: { children?: ReactNode; className?: string }) => <th scope="col" className={cx("px-3 py-2 text-left text-[13px] font-medium whitespace-nowrap text-dim", className)}>{children}</th>;
export const Td = ({ children, className }: { children?: ReactNode; className?: string }) => <td className={cx("px-3 py-2.5 align-top", className)}>{children}</td>;
