import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Eye, LogIn, RefreshCw, Sparkles } from "lucide-react";
import { type ReactNode, useState } from "react";
import { Link } from "react-router-dom";
import { api, type Analysis, type Detail, query, type Schemas } from "../lib/api";
import { dateTime, num } from "../lib/format";
import { useCode, useI18n } from "../lib/i18n";
import { useSession } from "../lib/session";
import { Cite, WithCites } from "./evidence";
import { useCopilot } from "./FetchCases";
import { Assessment } from "./status";
import { Button, CopyButton, cx, Dialog, ErrorState, Loading, Notice, Panel, useErrorText, useToast } from "./ui";

export type AiResult = { summary_tr: string; ai_assessment: string; confidence: string; evidence_ids: string[]; observations: string[]; hypotheses: string[]; unknowns: string[]; recommended_checks: string[]; similar_case_ids: string[]; draft_reply_tr: string };

const Block = ({ title, children }: { title: string; children: ReactNode }) => <section className="border-t border-line py-3.5"><h3 className="mb-1.5 font-semibold">{title}</h3>{children}</section>;
const TOP = 5;
/** En önemliler başta gelir; fazlası atılmaz, istenince açılır. */
function List({ items, onOpen, ordered }: { items: string[]; onOpen: (id: string) => void; ordered?: boolean }) {
  const { t } = useI18n();
  const [all, setAll] = useState(false);
  const Tag = ordered ? "ol" : "ul";
  return (
    <>
      <Tag className={cx("space-y-1.5 pl-5 marker:text-dim", ordered ? "list-decimal" : "list-disc")}>{(all ? items : items.slice(0, TOP)).map((x, i) => <li key={i} className="[overflow-wrap:anywhere]"><WithCites text={x} onOpen={onOpen} /></li>)}</Tag>
      {items.length > TOP && <button type="button" aria-expanded={all} className="mt-2 text-[13px] text-accent hover:underline" onClick={() => setAll(!all)}>{all ? t("aiPanel.less") : t("aiPanel.more", { n: items.length - TOP })}</button>}
    </>
  );
}

/** Sunucunun verdiği sorun kodunu okunur metne çevirir. */
function useProblem() {
  const code = useCode();
  return (p: string) => {
    const [kind, rest] = p.split(/:(.*)/);
    if (kind === "residual") return code("residual", rest);
    if (code("block", p) !== p) return code("block", p);
    return code("err", rest && ["schema", "evidence", "similar_case", "severity", "indicator"].includes(kind) ? kind : p);
  };
}

export function AiProblem({ a }: { a: Analysis }) {
  const { t } = useI18n();
  const label = useProblem();
  return (
    <Notice tone={a.status === "blocked" ? "danger" : "warn"}>
      <p>{t(`aiPanel.${a.status === "blocked" ? "blocked" : a.status === "invalid" ? "invalid" : "error"}`)}</p>
      {a.problems.length > 0 && <ul className="mt-1.5 list-disc pl-4 text-dim">{a.problems.slice(0, 6).map((p) => <li key={p}>{label(p)}</li>)}</ul>}
    </Notice>
  );
}

export function AiMeta({ a }: { a: Analysis }) {
  const { t, lang } = useI18n();
  const code = useCode();
  const rows: [string, ReactNode][] = [["provider", code("prov", a.provider)], ["model", a.model], ["prompt", a.prompt_version], ["policy", `v${a.mask_policy_version}`], ["evidenceVersion", `v${a.evidence_version}`], ["time", dateTime(a.created_at, lang)],
    ...(a.input_tokens === null ? [] : [["tokens", `${num(a.input_tokens, lang)} / ${num(a.output_tokens ?? 0, lang)}`]] as [string, ReactNode][]),
    ...(a.is_mock ? [] : [ ["latency", `${num(a.latency_ms ?? 0, lang)} ms`]] as [string, ReactNode][]), ["fingerprint", <span key="f" className="font-mono text-[12px]">{a.input_fingerprint.slice(0, 16)}</span>]];
  return <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-[13px]">{rows.map(([k, v]) => <div key={k} className="min-w-0"><dt className="text-dim">{t(`aiPanel.${k}`)}</dt><dd className="[overflow-wrap:anywhere]">{v}</dd></div>)}</dl>;
}

function Preview({ id, onClose }: { id: string; onClose: () => void }) {
  const { t } = useI18n();
  const code = useCode();
  const q = useQuery({ queryKey: ["egress", id], gcTime: 0, queryFn: () => api<Schemas["EgressPreview"]>(`/soc/incidents/${id}/egress-preview`) });
  return (
    <Dialog title={t("aiPanel.previewTitle")} onClose={onClose}>
      {q.isPending ? <Loading /> : q.isError ? <ErrorState error={q.error} retry={q.refetch} /> : q.data.blocked_reasons.length ? <Notice tone="danger"><p>{t("aiPanel.blocked")}</p><ul className="mt-1.5 list-disc pl-4 text-dim">{q.data.blocked_reasons.map((r) => <li key={r}>{code("residual", r.replace("residual:", ""))}</li>)}</ul></Notice> : (
        <><p className="mb-3 text-dim">{t("aiPanel.previewHint", { chars: q.data.characters, v: q.data.policy_version })}</p><pre className="max-h-[55vh] overflow-auto rounded-control bg-bg p-3 font-mono text-[12px] whitespace-pre-wrap [overflow-wrap:anywhere]">{JSON.stringify(q.data.payload, null, 2)}</pre></>
      )}
    </Dialog>
  );
}

export function AiPanel({ inc, onEvidence }: { inc: Detail; onEvidence: (id: string) => void }) {
  const { t } = useI18n();
  const { can } = useSession();
  const toast = useToast();
  const err = useErrorText();
  const qc = useQueryClient();
  const [preview, setPreview] = useState(false);
  const { state: copilot, connect, leave } = useCopilot();
  const viaCopilot = !!copilot?.active && inc.latest_analysis?.provider !== "copilot";
  const signin = !!copilot?.active && !copilot.signed_in;
  const a = inc.latest_analysis;
  const r = a?.status === "completed" ? (a.result as AiResult | null) : null;
  const waiting = inc.ai_status === "pending" || inc.ai_status === "queued";
  const again = useMutation({
    mutationFn: () => api<Schemas["JobRef"]>(`/soc/incidents/${inc.id}/analyses`, { method: "POST" }),
    onSuccess: (x) => { toast(t(x.queued ? "aiPanel.queued" : "aiPanel.already")); qc.invalidateQueries({ queryKey: ["incident", inc.id] }); }, onError: (e) => toast(err(e), "error"),
  });
  return (
    <Panel title={t("aiPanel.title")} actions={r && <span className="font-medium"><Assessment value={r.ai_assessment} status="completed" /></span>}>
      <div className="mb-4 flex flex-wrap items-center gap-2">
        {can("incident:reprocess") && signin && <Button small variant="primary" onClick={() => connect.mutate()} busy={connect.isPending}><LogIn size={14} aria-hidden />{t("copilot.connect")}</Button>}
        {can("incident:reprocess") && !signin && <Button small variant={a && !viaCopilot ? "default" : "primary"} onClick={() => again.mutate()} busy={again.isPending || waiting}>{waiting || again.isPending ? null : a && !viaCopilot ? <RefreshCw size={14} aria-hidden /> : <Sparkles size={14} aria-hidden />}{t(waiting ? "aiPanel.running" : viaCopilot ? "aiPanel.runCopilot" : a ? "aiPanel.reprocess" : "aiPanel.run")}</Button>}
        {can("egress:preview") && <Button small variant="ghost" onClick={() => setPreview(true)}><Eye size={14} aria-hidden />{t("aiPanel.preview")}</Button>}
        {can("incident:reprocess") && copilot?.active && copilot.signed_in && <p className="flex flex-wrap items-center gap-x-3 text-[13px] text-dim"><span className="[overflow-wrap:anywhere]">{t("copilot.account", { name: copilot.account ?? "" })}</span><button type="button" className="text-accent hover:underline" onClick={() => leave.mutate()}>{t("copilot.leave")}</button></p>}
      </div>
      {a?.is_mock && <p className="mb-3 inline-block rounded border border-warn/60 bg-warn/10 px-2 py-0.5 text-[13px]">{t("aiPanel.mock")}</p>}
      {waiting && <div className="mb-3"><Notice>{t(signin ? "copilot.waiting" : "aiPanel.pending")}</Notice></div>}
      {!a && !waiting && <div className="mb-3"><Notice>{t("aiPanel.notYet")}</Notice></div>}
      {a && !r && !waiting && <div className="mb-3"><AiProblem a={a} /></div>}
      {a && r && a.evidence_version < inc.evidence_version && <div className="mb-3"><Notice tone="warn">{t("aiPanel.outdated", { v: a.evidence_version })}</Notice></div>}
      {r && (
        <>
          <p className="mb-3 text-dim">{t("aiPanel.confidence")}: {t(`conf.${r.confidence}`)}. {t("aiPanel.disclaimer")}</p>
          <Block title={t("aiPanel.what")}><p className="max-w-[90ch] text-[15px] leading-6 [overflow-wrap:anywhere]"><WithCites text={r.summary_tr} onOpen={onEvidence} /></p></Block>
          <div className="grid gap-x-10 border-t border-line lg:grid-cols-2 [&>section]:border-t-0 max-lg:[&>section+section]:border-t">
          <Block title={t("aiPanel.evidence")}><List items={r.observations} onOpen={onEvidence} />
            <p className="mt-2 flex flex-wrap gap-1">{r.evidence_ids.filter((id) => !r.observations.some((o) => o.includes(id))).map((id) => <Cite key={id} id={id} onOpen={onEvidence} />)}</p></Block>
          {r.recommended_checks.length > 0 && <Block title={t("aiPanel.checks")}><List ordered items={r.recommended_checks} onOpen={onEvidence} /></Block>}
          {r.hypotheses.length > 0 && <Block title={t("aiPanel.hypotheses")}><List items={r.hypotheses} onOpen={onEvidence} /></Block>}
          {r.unknowns.length > 0 && <Block title={t("aiPanel.unknowns")}><List items={r.unknowns} onOpen={onEvidence} /></Block>}
          <Block title={t("aiPanel.similar")}>{r.similar_case_ids.length ? <p className="flex flex-wrap gap-2">{r.similar_case_ids.map((c) => { const hit = a!.retrieved_cases.find((x) => x.case_id === c); return hit?.incident_id ? <Link key={c} className="text-accent hover:underline" to={`/soc/incidents/${hit.incident_id}`}>{c}</Link> : <Link key={c} className="text-accent hover:underline" to={`/soc/incidents${query({ q: c })}`}>{c}</Link>; })}</p> : <p className="text-dim">{t("aiPanel.noSimilar")}</p>}</Block>
          </div>
          <Block title={t("aiPanel.draft")}>
            <p className="mb-2 rounded-control bg-bg p-4 whitespace-pre-wrap [overflow-wrap:anywhere]">{r.draft_reply_tr}</p>
            <div className="flex flex-wrap items-center gap-3"><CopyButton text={r.draft_reply_tr} label={t("aiPanel.copyDraft")} /><span className="min-w-0 flex-1 text-[13px] text-dim">{t("aiPanel.draftHint")}</span></div>
          </Block>
        </>
      )}
      {!!a?.omitted?.rows && <p className="mb-3 text-dim">{t("aiPanel.omitted", { n: Number(a.omitted.rows) })}</p>}
      {a && <details className="border-t border-line py-3"><summary className="cursor-pointer text-dim hover:text-ink">{t("aiPanel.meta")}</summary><div className="mt-3"><AiMeta a={a} /></div></details>}
      {preview && <Preview id={inc.id} onClose={() => setPreview(false)} />}
    </Panel>
  );
}
