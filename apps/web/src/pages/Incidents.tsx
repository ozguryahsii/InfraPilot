import { useMutation, useQuery } from "@tanstack/react-query";
import { ArrowDownWideNarrow, ArrowUpNarrowWide, Download, Search, SlidersHorizontal } from "lucide-react";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { VERDICTS } from "../components/charts";
import { FetchCases } from "../components/FetchCases";
import { IncidentTable } from "../components/IncidentTable";
import { PageTitle, useSources } from "../components/Shell";
import { SEVERITIES } from "../components/status";
import { Button, cx, Empty, ErrorState, Loading, Pagination, Panel, useErrorText, useToast } from "../components/ui";
import { api, ApiError, query, type Schemas } from "../lib/api";
import { dayLabel, rangeParams } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { useSession } from "../lib/session";
import { RangeSelect } from "./Overview";

const MULTI = {
  severity: { label: "col.severity", group: "sev", values: SEVERITIES as readonly string[] },
  ai: { label: "col.ai", group: "ai", values: ["likely_malicious", "suspicious", "needs_review", "likely_benign", "none"] },
  verdict: { label: "col.verdict", group: "verdict", values: [...VERDICTS, "pending"] },
  status: { label: "col.workflow", group: "workflow", values: ["open", "reviewing", "resolved"] },
} as const;
const SORTS = { updated_at: "col.updated", received_at: "col.received", severity: "col.severity", case_no: "col.case", title: "col.title" };

export function Incidents() {
  const { t, lang } = useI18n();
  const { can } = useSession();
  const toast = useToast();
  const err = useErrorText();
  const [sp, setSp] = useSearchParams();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState(sp.get("q") ?? "");
  const sources = useSources();
  const day = /^\d{4}-\d{2}-\d{2}$/.test(sp.get("day") ?? "") ? sp.get("day")! : "";
  const range = day ? "" : sp.get("range") ?? "all";
  const page = Math.max(1, Number(sp.get("page")) || 1), size = [10, 20, 50, 100].includes(Number(sp.get("size"))) ? Number(sp.get("size")) : 20;
  const sort = sp.get("sort") && sp.get("sort")! in SORTS ? sp.get("sort")! : "updated_at", order = sp.get("order") === "asc" ? "asc" : "desc";

  // Güncel adres okunur: hızlı ardışık seçimlerde önceki render'ın filtreleri geri gelmesin.
  const patch = (fn: (p: URLSearchParams) => void, keepPage = false) => { const n = new URLSearchParams(location.search); fn(n); if (!keepPage) n.delete("page"); setSp(n, { replace: true }); };
  const one = (k: string, v: string) => patch((n) => (v ? n.set(k, v) : n.delete(k)));
  const toggle = (k: string, v: string) => patch((n) => { const cur = n.getAll(k); n.delete(k); (cur.includes(v) ? cur.filter((x) => x !== v) : [...cur, v]).forEach((x) => n.append(k, x)); });

  const urlQ = sp.get("q") ?? "";
  useEffect(() => setQ(urlQ), [urlQ]);
  useEffect(() => {
    if (q === urlQ) return;
    const id = setTimeout(() => one("q", q), 300);
    return () => clearTimeout(id);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q]);

  // İstanbul yıl boyunca UTC+3'tür.
  const filters = () => ({
    q: urlQ, source: sp.get("source"), attention: sp.get("attention"),
    ...Object.fromEntries(Object.keys(MULTI).map((k) => [k, sp.getAll(k)])),
    ...(day ? { from: `${day}T00:00:00+03:00`, to: new Date(Date.parse(`${day}T00:00:00+03:00`) + 864e5).toISOString() } : rangeParams(range)),
  });
  const list = useQuery({
    queryKey: ["incidents", sp.toString()], placeholderData: (p) => p, refetchInterval: 30_000,
    queryFn: () => api<Schemas["IncidentPage"]>(`/soc/incidents${query({ ...filters(), page, page_size: size, sort, order })}`),
  });
  const exp = useMutation({
    mutationFn: async () => {
      const r = await fetch(`/api/v1/soc/incidents/export${query(filters())}`, { credentials: "same-origin" });
      if (!r.ok) throw new ApiError(r.status, (await r.json().catch(() => ({}))).detail ?? "");
      const a = document.createElement("a");
      a.href = URL.createObjectURL(await r.blob());
      a.download = "vakalar.csv";
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    },
    onSuccess: () => toast(t("incidents.exported")), onError: (e) => toast(err(e), "error"),
  });
  const active = Object.keys(MULTI).reduce((n, k) => n + sp.getAll(k).length, 0) + ["source", "attention", "day"].filter((k) => sp.get(k)).length;
  const select = "h-9 w-full rounded-control border border-line bg-bg px-3";

  return (
    <>
      <PageTitle title={t("incidents.title")}>
        {can("incident:export") && <Button onClick={() => exp.mutate()} busy={exp.isPending} disabled={!list.data?.total}><Download size={15} aria-hidden />{t("incidents.export")}</Button>}
        <FetchCases />
      </PageTitle>
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="relative min-w-52 flex-1 sm:max-w-sm"><Search size={15} className="absolute top-2.5 left-3 text-dim" aria-hidden />
          <input type="search" className="field bg-panel pl-9" aria-label={t("search.placeholder")} placeholder={t("search.placeholder")} value={q} onChange={(e) => setQ(e.target.value)} maxLength={200} /></div>
        {day ? <Button onClick={() => one("day", "")}>{t("range.day", { day: dayLabel(day, lang, true) })} ×</Button> : <RangeSelect all value={range} onChange={(r) => one("range", r)} />}
        <Button aria-expanded={open} aria-controls="filters" onClick={() => setOpen(!open)}><SlidersHorizontal size={15} aria-hidden />{t("incidents.filter")}{active > 0 && ` (${active})`}</Button>
        {(active > 0 || urlQ) && <Button variant="ghost" onClick={() => setSp({}, { replace: true })}>{t("incidents.clear")}</Button>}
        <div className="flex items-center gap-1 sm:ml-auto">
          <select aria-label={t("incidents.sort")} className="h-9 rounded-control border border-line bg-panel px-3" value={sort} onChange={(e) => one("sort", e.target.value)}>{Object.entries(SORTS).map(([k, l]) => <option key={k} value={k}>{t(l)}</option>)}</select>
          <Button aria-label={t(order === "desc" ? "incidents.desc" : "incidents.asc")} title={t(order === "desc" ? "incidents.desc" : "incidents.asc")} onClick={() => one("order", order === "desc" ? "asc" : "desc")}>{order === "desc" ? <ArrowDownWideNarrow size={16} aria-hidden /> : <ArrowUpNarrowWide size={16} aria-hidden />}</Button>
        </div>
      </div>
      {open && (
        <div id="filters" className="mb-4 grid gap-5 rounded-panel border border-line bg-panel p-4 sm:grid-cols-2 xl:grid-cols-5">
          {Object.entries(MULTI).map(([k, f]) => (
            <fieldset key={k}><legend className="mb-1.5 text-dim">{t(f.label)}</legend>
              {f.values.map((v) => <label key={v} className="flex items-center gap-2 py-0.5"><input type="checkbox" className="size-4 accent-(--accent)" checked={sp.getAll(k).includes(v)} onChange={() => toggle(k, v)} />{t(`${f.group}.${v}`)}</label>)}
            </fieldset>
          ))}
          <div className="space-y-3">
            <label className="block"><span className="mb-1.5 block text-dim">{t("filter.attention")}</span><select className={select} value={sp.get("attention") ?? ""} onChange={(e) => one("attention", e.target.value)}><option value="">{t("common.all")}</option>{["review", "update", "gaps"].map((a) => <option key={a} value={a}>{t(`attention.${a}`)}</option>)}</select></label>
            <label className="block"><span className="mb-1.5 block text-dim">{t("col.source")}</span><select className={select} value={sp.get("source") ?? ""} onChange={(e) => one("source", e.target.value)}><option value="">{t("common.all")}</option>{sources.data?.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</select></label>
          </div>
        </div>
      )}
      <Panel flush className={cx(list.isPlaceholderData && "opacity-60")}>
        {list.isPending ? <Loading rows={8} /> : list.isError ? <div className="p-4"><ErrorState error={list.error} retry={list.refetch} /></div> : (
          <>
            <p className="sr-only" aria-live="polite">{t("incidents.count", { n: list.data.total })}</p>
            {list.data.items.length ? <IncidentTable rows={list.data.items} /> : active > 0 || urlQ || range !== "all" || page > 1 ? <Empty title={t("incidents.empty")}>{t("incidents.emptyHint")}</Empty> : <Empty title={t("incidents.none")}>{t("incidents.noneHint")}</Empty>}
            <Pagination page={page} size={size} total={list.data.total} onPage={(p) => patch((n) => n.set("page", String(p)), true)} onSize={(s) => one("size", String(s))} />
          </>
        )}
      </Panel>
    </>
  );
}
