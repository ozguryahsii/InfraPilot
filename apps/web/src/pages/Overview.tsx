import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CloudOff, RefreshCw } from "lucide-react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { DailyChart, VerdictBars } from "../components/charts";
import { IncidentTable } from "../components/IncidentTable";
import { FetchCases } from "../components/FetchCases";
import { PageTitle, useSources } from "../components/Shell";
import { Button, Empty, ErrorState, Loading, Panel, Skeleton, Tip } from "../components/ui";
import { api, query, type Schemas } from "../lib/api";
import { dateTime, dayRange, duration, num, percent, RANGES, rangeParams } from "../lib/format";
import { useCode, useI18n } from "../lib/i18n";

export function RangeSelect({ value, onChange, all }: { value: string; onChange: (v: string) => void; all?: boolean }) {
  const { t } = useI18n();
  return (
    <select aria-label={t("range.label")} className="h-9 rounded-control border border-line bg-panel px-3" value={value} onChange={(e) => onChange(e.target.value)}>
      {[...Object.keys(RANGES), ...(all ? ["all"] : [])].map((r) => <option key={r} value={r}>{t(`range.${r}`)}</option>)}
    </select>
  );
}

function Kpi({ id, value, sub, to }: { id: string; value: string; sub?: string; to?: string }) {
  const { t } = useI18n();
  const v = <span className="text-[26px] leading-8 font-semibold tracking-tight">{value}</span>;
  return (
    <div className="min-w-0 bg-panel p-4 sm:last:col-span-2 lg:last:col-span-1">
      <dt className="flex items-start justify-between gap-2 text-dim">{t(`kpi.${id}`)}<Tip text={t(`kpi.${id}.tip`)} /></dt>
      <dd className="mt-1.5">{to ? <Link to={to} className="hover:underline">{v}</Link> : v}{sub && <span className="block text-[13px] text-dim">{sub}</span>}</dd>
    </div>
  );
}

export function Overview() {
  const { t, lang } = useI18n();
  const code = useCode();
  const [sp, setSp] = useSearchParams();
  const nav = useNavigate();
  const qc = useQueryClient();
  const range = RANGES[sp.get("range") ?? ""] ? sp.get("range")! : "7d";
  const m = useQuery({
    queryKey: ["metrics", range], refetchInterval: 60_000,
    queryFn: async () => { const p = rangeParams(range); return { ...(await api<Schemas["Metrics"]>(`/soc/metrics${query(p)}`)), days: dayRange(new Date(p.from!), new Date(p.to!)) }; },
  });
  const recent = useQuery({ queryKey: ["incidents", "recent", range], refetchInterval: 60_000, queryFn: () => api<Schemas["IncidentPage"]>(`/soc/incidents${query({ ...rangeParams(range), page_size: 8, sort: "received_at" })}`) });
  const sources = useSources();
  const refresh = useMutation({ mutationFn: () => Promise.all([m.refetch(), recent.refetch(), qc.invalidateQueries({ queryKey: ["sources"] })]) });
  const list = (q: string) => `/soc/incidents?range=${range}&${q}`;
  const d = m.data;
  const active = sources.data?.filter((s) => s.enabled && s.health !== "not_configured") ?? [];

  return (
    <>
      <PageTitle title={t("nav.overview")}>
        <RangeSelect value={range} onChange={(r) => setSp({ range: r }, { replace: true })} />
        <Button onClick={() => refresh.mutate()} busy={refresh.isPending}><RefreshCw size={15} aria-hidden className={refresh.isPending ? "hidden" : ""} />{t("common.refresh")}</Button>
        <FetchCases />
      </PageTitle>
      {active.map((s) => (
        <p key={s.id} className="-mt-3 mb-4 flex items-center gap-2 text-dim">{s.health !== "connected" && <CloudOff size={15} className="text-danger-ink" aria-hidden />}
          {t("overview.sourceStatus", { name: s.name, health: code("health", s.health), at: dateTime(s.last_success_at, lang) || t("common.never") })}</p>
      ))}

      {m.isError ? <ErrorState error={m.error} retry={m.refetch} /> : !d ? <Skeleton className="h-28 w-full" /> : (
        <dl className="grid gap-px overflow-hidden rounded-panel border border-line bg-line sm:grid-cols-2 lg:grid-cols-5">
          <Kpi id="total" value={num(d.total, lang)} to={list("")} />
          <Kpi id="open" value={num(d.open_critical_high, lang)} to={list("severity=CRITICAL&severity=HIGH&status=open&status=reviewing")} />
          <Kpi id="awaiting" value={num(d.awaiting_review, lang)} to={list("attention=review")} />
          <Kpi id="analyzed" value={d.analyzed_pct === null ? "–" : percent(d.analyzed_pct, lang)} sub={t("kpi.analyzed.sub", { n: d.analyzed, total: d.total })} />
          <Kpi id="avg" value={d.avg_review_seconds === null ? "–" : duration(d.avg_review_seconds, lang)} sub={d.reviewed ? t("kpi.avg.sub", { n: d.reviewed }) : t("kpi.avg.none")} />
        </dl>
      )}

      <div className="mt-5 grid gap-5 xl:grid-cols-[minmax(0,2fr)_minmax(280px,1fr)]">
        <Panel title={t("overview.daily")}>{d ? d.total ? <DailyChart daily={d.daily} days={d.days} onDay={(day) => nav(`/soc/incidents?day=${day}`)} /> : <Empty title={t("overview.noIncidents")}>{t("overview.noIncidentsHint")}</Empty> : m.isError ? null : <Skeleton className="h-52 w-full" />}</Panel>
        <Panel title={t("overview.verdicts")}>{d ? <VerdictBars verdicts={d.verdicts} onPick={(v) => nav(list(`verdict=${v}`))} /> : m.isError ? null : <Skeleton className="h-52 w-full" />}</Panel>
      </div>

      <div className="mt-5 grid items-start gap-5 xl:grid-cols-[minmax(0,2fr)_minmax(280px,1fr)]">
        <Panel flush title={t("overview.recent")} actions={<Link to={list("")} className="text-accent hover:underline">{t("overview.viewAll")}</Link>}>
          {recent.isPending ? <Loading /> : recent.isError ? <div className="p-4"><ErrorState error={recent.error} retry={recent.refetch} /></div> : recent.data.items.length ? <IncidentTable compact rows={recent.data.items} /> : <Empty title={t("overview.noIncidents")}>{t("overview.noIncidentsHint")}</Empty>}
        </Panel>
        <Panel title={t("overview.attention")}>
          {d ? (
            <ul className="divide-y divide-line">
              {[
                ["overview.gaps", d.evidence_gap, list("attention=gaps")],
                ["overview.disagree", d.ai_disagreement, null],
                ["overview.failed", d.unprocessed_files, "/settings/jobs"],
                ["overview.parser", d.parser_success_pct === null ? "–" : percent(d.parser_success_pct, lang), null],
                ["overview.approved", d.approved_knowledge, "/soc/learning"],
              ].map(([k, v, to]) => (
                <li key={k as string} className="flex items-center justify-between gap-3 py-2.5">{to ? <Link to={to as string} className="hover:underline">{t(k as string)}</Link> : t(k as string)}<span className="font-medium tabular-nums">{v}</span></li>
              ))}
            </ul>
          ) : m.isError ? null : <Skeleton className="h-40 w-full" />}
        </Panel>
      </div>
    </>
  );
}
