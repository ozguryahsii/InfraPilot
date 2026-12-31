import { useState } from "react";
import type { Schemas } from "../lib/api";
import { dayLabel, num } from "../lib/format";
import { useCode, useI18n } from "../lib/i18n";
import { SEVERITIES, sevColor } from "./status";
import { Button, Td, Th } from "./ui";

type Day = { date: string; counts: Record<string, number> };
const sum = (d: Day) => Object.values(d.counts).reduce((a, b) => a + b, 0);

function nice(max: number): number[] {
  if (max <= 4) return Array.from({ length: Math.max(max, 1) + 1 }, (_, i) => i);
  const raw = max / 4, mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 5, 10].map((m) => m * mag).find((s) => s >= raw)!;
  return Array.from({ length: Math.ceil(max / step) + 1 }, (_, i) => i * step);
}

/** Yığılmış günlük sütunlar. Renk yanında lejant, ipucu ve tablo görünümü bulunur. */
export function DailyChart({ daily, days, onDay }: { daily: Schemas["Metrics"]["daily"]; days: string[]; onDay: (day: string) => void }) {
  const { t, lang } = useI18n();
  const code = useCode();
  const [table, setTable] = useState(false);
  const [active, setActive] = useState<number | null>(null);
  const map = new Map(daily.map((d) => [d.date as string, d.counts as Record<string, number>]));
  const data: Day[] = days.map((date) => ({ date, counts: map.get(date) ?? {} }));
  const used = SEVERITIES.filter((s) => data.some((d) => d.counts[s]));
  const ticks = nice(Math.max(...data.map(sum), 1));
  const top = ticks[ticks.length - 1];
  const every = Math.ceil(data.length / 8);
  const a = active === null ? null : data[active];

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <ul className="flex flex-wrap gap-x-4 gap-y-1">{used.map((s) => <li key={s} className="flex items-center gap-1.5 text-[13px]"><span aria-hidden className="size-2.5 rounded-[3px]" style={{ background: sevColor(s) }} />{code("sev", s)}</li>)}</ul>
        <Button variant="ghost" small onClick={() => setTable(!table)}>{t(table ? "chart.chart" : "chart.table")}</Button>
      </div>
      {table ? (
        <div className="max-h-64 overflow-auto" tabIndex={0} role="region" aria-label={t("overview.daily")}>
          <table className="w-full"><thead><tr><Th>{t("chart.day")}</Th>{used.map((s) => <Th key={s} className="text-right">{code("sev", s)}</Th>)}<Th className="text-right">{t("chart.total")}</Th></tr></thead>
            <tbody>{data.map((d) => <tr key={d.date} className="border-t border-line"><Td className="py-1.5 whitespace-nowrap">{dayLabel(d.date, lang)}</Td>{used.map((s) => <Td key={s} className="py-1.5 text-right">{d.counts[s] ?? 0}</Td>)}<Td className="py-1.5 text-right font-medium">{sum(d)}</Td></tr>)}</tbody></table>
        </div>
      ) : (
        <div className="relative pl-7">
          <div className="relative h-44" onMouseLeave={() => setActive(null)}>
            {ticks.map((n) => (
              <div key={n} aria-hidden className="absolute inset-x-0 border-t border-line" style={{ bottom: `${(n / top) * 100}%` }}>
                <span className="absolute -top-2.5 -left-7 w-5 text-right text-[12px] text-dim">{num(n, lang)}</span>
              </div>
            ))}
            <div className="absolute inset-0 flex">
              {data.map((d, i) => (
                <button key={d.date} type="button" onClick={() => onDay(d.date)} onMouseEnter={() => setActive(i)} onFocus={() => setActive(i)} onBlur={() => setActive(null)}
                  aria-label={`${dayLabel(d.date, lang, true)}: ${t("incidents.count", { n: sum(d) })}${used.filter((s) => d.counts[s]).map((s) => `, ${code("sev", s)} ${d.counts[s]}`).join("")}`}
                  className="group flex h-full min-w-0 flex-1 items-end justify-center -outline-offset-2 hover:bg-raised/60">
                  <span className="flex h-full w-3/5 max-w-6 flex-col justify-end gap-[2px]">
                    {used.filter((s) => d.counts[s]).map((s) => <span key={s} className="block w-full shrink-0 first:rounded-t-[4px]" style={{ height: `calc(${(d.counts[s] / top) * 100}% - 2px)`, background: sevColor(s) }} />)}
                  </span>
                </button>
              ))}
            </div>
            {a && (
              <div role="presentation" className="pointer-events-none absolute top-0 z-10 w-40 rounded-control border border-line bg-raised p-2.5 text-[13px] shadow-(--shadow)"
                style={active! < data.length / 2 ? { left: `calc(${((active! + 1) / data.length) * 100}% + 4px)` } : { right: `calc(${((data.length - active!) / data.length) * 100}% + 4px)` }}>
                <p className="mb-1 font-medium">{dayLabel(a.date, lang, true)}</p>
                {used.filter((s) => a.counts[s]).map((s) => <p key={s} className="flex items-center gap-1.5"><span className="size-2 rounded-[2px]" style={{ background: sevColor(s) }} />{code("sev", s)}<span className="ml-auto">{a.counts[s]}</span></p>)}
                <p className="flex justify-between text-dim">{t("chart.total")}<span>{sum(a)}</span></p>
              </div>
            )}
          </div>
          <div aria-hidden className="mt-1.5 flex text-[12px] text-dim">{data.map((d, i) => <span key={d.date} className={`min-w-0 flex-1 ${(data.length - 1 - i) % (every * 2) ? "max-sm:invisible" : ""} text-center whitespace-nowrap`}>{(data.length - 1 - i) % every === 0 ? <span className="-mx-4">{dayLabel(d.date, lang)}</span> : ""}</span>)}</div>
        </div>
      )}
    </div>
  );
}

export const VERDICTS = ["true_positive", "benign_true_positive", "false_positive", "inconclusive"] as const;
export function VerdictBars({ verdicts, onPick }: { verdicts: Record<string, number>; onPick: (v: string) => void }) {
  const { t, lang } = useI18n();
  const rows = [...VERDICTS, "pending" as const];
  const max = Math.max(...rows.map((r) => verdicts[r] ?? 0), 1);
  return (
    <ul>
      {rows.map((r) => {
        const n = verdicts[r] ?? 0;
        return (
          <li key={r} className={r === "pending" ? "mt-2 border-t border-line pt-2" : ""}>
            <button type="button" onClick={() => onPick(r)} className="w-full rounded-control px-1.5 py-1.5 text-left hover:bg-raised">
              <span className="mb-1 flex justify-between gap-3"><span className={r === "pending" ? "text-dim" : ""}>{t(`verdict.${r}`)}</span><span className="tabular-nums">{num(n, lang)}</span></span>
              <span aria-hidden className="block h-2 rounded-r-[4px]" style={{ width: `${(n / max) * 100}%`, minWidth: n ? 4 : 1, background: r === "pending" ? "var(--neutral-bar)" : "var(--bar)" }} />
            </button>
          </li>
        );
      })}
    </ul>
  );
}
