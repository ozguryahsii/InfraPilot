import type { Lang } from "./i18n";

const TZ = "Europe/Istanbul";
const loc = (l: Lang) => (l === "tr" ? "tr-TR" : "en-GB");

export const dateTime = (iso: string | null | undefined, l: Lang) =>
  iso ? new Intl.DateTimeFormat(loc(l), { timeZone: TZ, day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" }).format(new Date(iso)) : "";
export const dayLabel = (iso: string, l: Lang, long = false) =>
  new Intl.DateTimeFormat(loc(l), { timeZone: "UTC", day: "numeric", month: long ? "long" : "short", ...(long && { weekday: "long" }) }).format(new Date(`${iso}T00:00:00Z`));
export const num = (n: number, l: Lang) => new Intl.NumberFormat(loc(l)).format(n);
export const percent = (n: number, l: Lang) => new Intl.NumberFormat(loc(l), { style: "percent", maximumFractionDigits: 0 }).format(n / 100);

export function duration(sec: number, l: Lang): string {
  const h = Math.floor(sec / 3600), m = Math.round((sec % 3600) / 60);
  const [H, M, D] = l === "tr" ? ["sa", "dk", "gün"] : ["h", "min", "d"];
  if (h >= 48) return `${num(Math.round(h / 24), l)} ${D}`;
  return h ? `${h} ${H} ${m} ${M}` : `${m} ${M}`;
}
export function bytes(n: number, l: Lang): string {
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0, v = n;
  while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
  return `${new Intl.NumberFormat(loc(l), { maximumFractionDigits: i ? 2 : 0 }).format(v)} ${u[i]}`;
}
/** İstanbul gününe göre aralıktaki tüm günler; olay olmayan gün de eksende görünür. */
export function dayRange(from: Date, to: Date): string[] {
  const f = new Intl.DateTimeFormat("en-CA", { timeZone: TZ });
  const out: string[] = [];
  const end = f.format(to);
  for (let d = new Date(`${f.format(from)}T00:00:00Z`); ; d = new Date(d.getTime() + 864e5)) {
    const s = d.toISOString().slice(0, 10);
    out.push(s);
    if (s >= end || out.length > 400) return out;
  }
}
export const RANGES: Record<string, number> = { "24h": 1, "7d": 7, "30d": 30, "90d": 90 };
export function rangeParams(r: string): { from?: string; to?: string } {
  const days = RANGES[r];
  if (!days) return {};
  const to = new Date();
  return { from: new Date(to.getTime() - days * 864e5).toISOString(), to: to.toISOString() };
}
