import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDown, ArrowLeft, Paperclip } from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { AiMeta, AiPanel, AiProblem, type AiResult } from "../components/AiPanel";
import { AuditTable } from "../components/AuditTable";
import { EvidenceView, RawButton } from "../components/evidence";
import { ReviewPanel } from "../components/ReviewPanel";
import { Assessment, Severity, Verdict, Workflow } from "../components/status";
import { Button, Empty, ErrorState, Loading, Notice, Panel, Tabs, useToast } from "../components/ui";
import { api, type Detail, type Evidence, query, type Schemas } from "../lib/api";
import { bytes, dateTime } from "../lib/format";
import { useCode, useI18n } from "../lib/i18n";
import { useSession } from "../lib/session";

const Field = ({ label, children }: { label: string; children: ReactNode }) => {
  const { t } = useI18n();
  return <div className="min-w-0"><dt className="text-[13px] text-dim">{label}</dt><dd className="[overflow-wrap:anywhere]">{children || <span className="text-dim">{t("common.missing")}</span>}</dd></div>;
};

type Warn = { code: string; attachment?: string; field?: string; fields?: string[]; count?: number; shown?: number; total?: number };
function Warnings({ list }: { list: Warn[] }) {
  const { t } = useI18n();
  const code = useCode();
  return (
    <ul className="space-y-1.5">{list.map((w, i) => (
      <li key={i}>{code("warn", w.code)}<span className="text-dim">{[w.attachment, w.field ?? w.fields?.join(", "), w.shown !== undefined ? t("warn.shown", { shown: w.shown, total: w.total ?? 0 }) : w.count ? t("warn.count", { n: w.count }) : ""].filter(Boolean).map((x) => `, ${x}`).join("")}</span></li>))}</ul>
  );
}

function OverviewTab({ inc }: { inc: Detail }) {
  const { t, lang } = useI18n();
  const code = useCode();
  const v = inc.versions[0];
  const events = [
    ...(inc.event_at ? [{ at: inc.event_at, text: t("timeline.event") }] : []),
    ...inc.versions.map((x) => ({ at: x.received_at, text: t("timeline.version", { v: x.version }) })),
    ...inc.analyses.map((a) => ({ at: a.created_at, text: t("timeline.analysis", { n: a.sequence, status: code("aiStatus", a.status) }) })),
    ...inc.reviews.map((r) => ({ at: r.created_at, text: t("timeline.review", { who: r.analyst, verdict: code("verdict", r.verdict) }) })),
  ].sort((a, b) => a.at.localeCompare(b.at));
  const att = (v?.attachments ?? []) as { name: string; size: number; status: string; rows?: number }[];
  return (
    <div className="space-y-5">
      {!!v?.warnings.length && <Notice tone="warn"><p className="mb-1.5 font-medium">{t("detail.warnings")}</p><Warnings list={v.warnings as Warn[]} /></Notice>}
      <Panel title={t("detail.summary")}>
        <dl className="grid gap-x-6 gap-y-3.5 sm:grid-cols-2 xl:grid-cols-3">
          <Field label={t("detail.rule")}>{inc.rule_name}</Field><Field label={t("detail.type")}>{code("event", inc.event_type)}</Field><Field label={t("detail.event_at")}>{dateTime(inc.event_at, lang)}</Field>
          <Field label={t("detail.source_system")}>{inc.source_system}</Field><Field label={t("detail.process")}>{inc.process_name}</Field><Field label={t("detail.provider")}>{inc.provider}</Field>
          <Field label={t("incident.sourceNo")}>{inc.provider_incident_id}</Field><Field label={t("detail.sourceName")}>{inc.source_name}</Field><Field label={t("detail.first_review")}>{dateTime(inc.first_reviewed_at, lang) || t("common.never")}</Field>
        </dl>
        {v?.description && <><h3 className="mt-5 mb-1.5 font-semibold">{t("detail.description")}</h3><p className="max-w-[75ch] whitespace-pre-wrap [overflow-wrap:anywhere]">{v.description}</p></>}
      </Panel>
      <div className="grid gap-5 md:grid-cols-2">
        <Panel title={t("detail.timeline")}><ol className="space-y-3 border-l border-line pl-4">{events.map((e, i) => <li key={i} className="relative"><span aria-hidden className="absolute top-1.5 -left-[20.5px] size-2 rounded-full bg-accent" />{e.text}<span className="block text-[13px] text-dim">{dateTime(e.at, lang)}</span></li>)}</ol></Panel>
        <div className="flex flex-col gap-5">
          {att.length > 0 && <Panel className="flex-1" title={t("detail.attachments")}><ul className="divide-y divide-line">{att.map((a, i) => <li key={i} className="flex items-start gap-2 py-2"><Paperclip size={15} className="mt-0.5 shrink-0 text-dim" aria-hidden /><span className="min-w-0 flex-1 [overflow-wrap:anywhere]">{a.name}<span className="block text-[13px] text-dim">{bytes(a.size, lang)}{a.rows !== undefined && `, ${t("att.rows", { n: a.rows })}`}</span></span><span className={a.status === "quarantined" ? "text-danger-ink" : "text-dim"}>{code("att", a.status)}</span></li>)}</ul></Panel>}
          <Panel className="flex-1" title={t("detail.masked")}>{v && Object.keys(v.redaction_counts).length ? <ul className="space-y-1.5">{Object.entries(v.redaction_counts).map(([k, n]) => <li key={k} className="flex justify-between gap-3">{code("class", k)}<span className="tabular-nums">{n}</span></li>)}</ul> : <p className="text-dim">{t("detail.noMasked")}</p>}</Panel>
        </div>
      </div>
    </div>
  );
}

function EvidenceTab({ inc, focus }: { inc: Detail; focus: string | null }) {
  const { t } = useI18n();
  const { can } = useSession();
  const [version, setVersion] = useState<number | null>(focus ? null : inc.evidence_version);
  useEffect(() => { if (focus) setVersion(null); }, [focus]);
  const q = useQuery({ queryKey: ["evidence", inc.id, version, inc.evidence_version], queryFn: () => api<Evidence[]>(`/soc/incidents/${inc.id}/evidence${query({ version })}`) });
  return (
    <Panel flush>
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line p-4">
        <label className="flex items-center gap-2 text-dim">{t("evidence.version")}<select className="h-8 rounded-control border border-line bg-bg px-2 text-ink" value={version ?? ""} onChange={(e) => setVersion(e.target.value ? +e.target.value : null)}><option value="">{t("evidence.allVersions")}</option>{inc.versions.map((v) => <option key={v.id} value={v.version}>{t("evidence.versionN", { v: v.version })}</option>)}</select></label>
        {can("raw:read") && <RawButton id={inc.id} version={version ?? undefined} />}
      </div>
      {q.isPending ? <Loading /> : q.isError ? <div className="p-4"><ErrorState error={q.error} retry={q.refetch} /></div> : q.data.length ? <EvidenceView rows={q.data} focus={focus} /> : <Empty title={t("evidence.none")} />}
    </Panel>
  );
}

function NotesTab({ inc }: { inc: Detail }) {
  const { t, lang } = useI18n();
  const { can } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const [body, setBody] = useState("");
  const add = useMutation({ mutationFn: () => api(`/soc/incidents/${inc.id}/notes`, { method: "POST", body: { body } }), onSuccess: () => { setBody(""); toast(t("notes.added")); qc.invalidateQueries({ queryKey: ["incident", inc.id] }); } });
  return (
    <Panel>
      {can("note:write") && <form className="mt-2 mb-4 space-y-2" onSubmit={(e) => { e.preventDefault(); if (body.trim()) add.mutate(); }}>
        <label className="block"><span className="mb-1.5 block">{t("notes.label")}</span><textarea className="field h-20 py-2" value={body} maxLength={4000} onChange={(e) => setBody(e.target.value)} /></label>
        {add.isError && <ErrorState error={add.error} />}
        <div className="flex items-center gap-3"><Button type="submit" busy={add.isPending} disabled={!body.trim()}>{t("notes.add")}</Button><span className="text-[13px] text-dim">{t("notes.hint")}</span></div></form>}
      {inc.notes.length ? <ul className="divide-y divide-line">{inc.notes.map((n) => <li key={n.id} className="py-3"><p className="whitespace-pre-wrap [overflow-wrap:anywhere]">{n.body}</p><p className="mt-1 text-[13px] text-dim">{t("review.byline", { who: n.author, at: dateTime(n.created_at, lang) })}</p></li>)}</ul> : <Empty title={t("notes.empty")} />}
    </Panel>
  );
}

function SimilarTab({ id }: { id: string }) {
  const { t, lang } = useI18n();
  const q = useQuery({ queryKey: ["similar", id], queryFn: () => api<Schemas["SimilarCase"][]>(`/soc/incidents/${id}/similar`) });
  if (q.isPending) return <Loading />;
  if (q.isError) return <ErrorState error={q.error} retry={q.refetch} />;
  if (!q.data.length) return <Panel><Empty title={t("similar.empty")}>{t("similar.emptyHint")}</Empty></Panel>;
  return (
    <Panel flush><ul className="divide-y divide-line">{q.data.map((s) => (
      <li key={s.knowledge_id} className="p-4">
        <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2"><span><Link to={`/soc/incidents/${s.incident_id}`} className="font-medium text-accent hover:underline">{s.case_id}</Link> <span className="font-medium">{s.title}</span></span><span className="flex flex-wrap gap-x-4 text-dim"><Verdict value={s.verdict} />{dateTime(s.received_at, lang)}</span></div>
        <div className="grid gap-4 md:grid-cols-3">
          <div><h3 className="mb-1 text-[13px] text-dim">{t("similar.why")}</h3><ul className="space-y-0.5">{s.reasons.map((r) => <li key={r}>{r}</li>)}</ul></div>
          <div><h3 className="mb-1 text-[13px] text-dim">{t("similar.diff")}</h3><ul className="space-y-0.5">{s.differences.map((r) => <li key={r}>{r}</li>)}</ul></div>
          <div><h3 className="mb-1 text-[13px] text-dim">{t("similar.lesson")}</h3><p className="whitespace-pre-wrap [overflow-wrap:anywhere]">{s.lesson}</p></div>
        </div></li>))}</ul></Panel>
  );
}

function HistoryTab({ inc }: { inc: Detail }) {
  const { t, lang } = useI18n();
  if (!inc.analyses.length) return <Panel><Empty title={t("aiPanel.noHistory")} /></Panel>;
  return (
    <Panel flush><ol className="divide-y divide-line">{inc.analyses.map((a) => (
      <li key={a.id}><details><summary className="flex cursor-pointer flex-wrap items-center gap-x-4 gap-y-1 p-4 -outline-offset-2 hover:bg-raised/60"><span className="font-medium">#{a.sequence}</span><Assessment value={(a.result as AiResult | null)?.ai_assessment ?? null} status={a.status} /><span className="text-dim">{t("evidence.versionN", { v: a.evidence_version })}</span><span className="ml-auto text-dim">{dateTime(a.created_at, lang)}</span></summary>
        <div className="space-y-4 px-4 pb-4">{a.result ? <p className="max-w-[75ch]">{(a.result as AiResult).summary_tr}</p> : <AiProblem a={a} />}<AiMeta a={a} /></div></details></li>))}</ol></Panel>
  );
}

function AuditTab({ id }: { id: string }) {
  const q = useQuery({ queryKey: ["incident-audit", id], queryFn: () => api<Schemas["AuditOut"][]>(`/soc/incidents/${id}/audit`) });
  return <Panel flush>{q.isPending ? <Loading /> : q.isError ? <div className="p-4"><ErrorState error={q.error} retry={q.refetch} /></div> : <AuditTable rows={q.data} />}</Panel>;
}

export function IncidentPage() {
  const { id = "" } = useParams();
  const { t, lang } = useI18n();
  const { can } = useSession();
  const qc = useQueryClient();
  const [sp, setSp] = useSearchParams();
  const q = useQuery({
    queryKey: ["incident", id], queryFn: () => api<Detail>(`/soc/incidents/${id}`),
    refetchInterval: (s) => (["pending", "queued"].includes(s.state.data?.ai_status ?? "") ? 2_000 : 30_000),
  });
  const ev = useQuery({ queryKey: ["evidence", id, null, q.data?.evidence_version], enabled: !!q.data, queryFn: () => api<Evidence[]>(`/soc/incidents/${id}/evidence`) });
  const unseen = q.data?.unseen_update && can("note:write");
  useEffect(() => { if (unseen) api(`/soc/incidents/${id}/seen`, { method: "POST" }).then(() => qc.invalidateQueries({ queryKey: ["incidents"] })).catch(() => {}); }, [id, unseen, qc]);
  const [target, setTarget] = useState<string | null>(null);
  const shown = sp.get("tab") ?? "overview";
  useEffect(() => { // sekme gerçekten değişip kutu görünür olduktan sonra
    if (!target || shown !== "overview") return;
    document.getElementById(target)?.scrollIntoView();
    setTarget(null);
  }, [target, shown]);
  if (q.isPending) return <Loading rows={8} />;
  if (q.isError) return <div className="max-w-xl"><ErrorState error={q.error} retry={q.refetch} /></div>;
  const inc = q.data;
  const tabs = [{ id: "overview", label: t("tab.overview") }, { id: "evidence", label: t("tab.evidence"), count: ev.data?.length }, { id: "ai", label: t("tab.ai"), count: inc.analyses.length }, { id: "notes", label: t("tab.notes"), count: inc.notes.length }, { id: "similar", label: t("tab.similar") }, ...(can("incident:audit") ? [{ id: "audit", label: t("tab.audit") }] : [])];
  const tab = tabs.some((x) => x.id === sp.get("tab")) ? sp.get("tab")! : "overview";
  const openEvidence = (ref: string) => setSp({ tab: "evidence", ref }); // Geri düğmesi değerlendirmeye döndürür
  const jump = (to: string) => { if (tab !== "overview") setSp({ tab: "overview" }, { replace: true }); setTarget(to); };
  return (
    <>
      <Link to="/soc/incidents" className="mb-3 inline-flex items-center gap-1.5 text-dim hover:text-ink"><ArrowLeft size={15} aria-hidden />{t("incident.back")}</Link>
      <h1 className="text-[22px] leading-7 font-semibold tracking-tight [overflow-wrap:anywhere]">{inc.title}</h1>
      <div className="mt-2 mb-5 flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2"><Severity value={inc.source_severity} /><span className="text-dim">{inc.case_no}</span><Assessment value={inc.ai_assessment} status={inc.ai_status} /><Verdict value={inc.current_verdict} stale={inc.verdict_stale} /><Workflow value={inc.workflow_status} /><span className="text-dim">{t("col.received")}: {dateTime(inc.received_at, lang)}</span></div>
        <div className="flex flex-wrap gap-2"><Button small onClick={() => jump("ai")}><ArrowDown size={14} aria-hidden />{t("aiPanel.title")}</Button><Button small onClick={() => jump("review")}><ArrowDown size={14} aria-hidden />{t("review.title")}</Button></div>
      </div>
      <Tabs label={t("tab.label")} tabs={tabs} value={tab} onChange={(x) => setSp({ tab: x }, { replace: true })} />
      <div role="tabpanel" id="tabpanel" aria-labelledby={`tab-${tab}`} className="pt-5">
        {tab === "overview" && <OverviewTab inc={inc} />}
        {tab === "evidence" && <EvidenceTab key={inc.id} inc={inc} focus={sp.get("ref")} />}
        {tab === "ai" && <HistoryTab inc={inc} />}
        {tab === "notes" && <NotesTab inc={inc} />}
        {tab === "similar" && <SimilarTab id={inc.id} />}
        {tab === "audit" && <AuditTab id={inc.id} />}
        {/* Sekme değişince yarım kalan karar silinmesin diye kaldırılmaz, gizlenir. */}
        <div hidden={tab !== "overview"} className="mt-5 space-y-5">
          <div id="ai" className="scroll-mt-20"><AiPanel inc={inc} onEvidence={openEvidence} /></div>
          <div id="review" className="scroll-mt-20"><ReviewPanel key={inc.id} inc={inc} evidence={ev.data ?? []} onEvidence={openEvidence} /></div>
        </div>
      </div>
    </>
  );
}
