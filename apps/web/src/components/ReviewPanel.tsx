import { useMutation, useQueryClient } from "@tanstack/react-query";
import { CheckCheck, Play, RotateCcw } from "lucide-react";
import { type FormEvent, useState } from "react";
import { api, type Detail, type Evidence } from "../lib/api";
import { dateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { useSession } from "../lib/session";
import { VERDICTS } from "./charts";
import { Cite } from "./evidence";
import { Verdict, Workflow } from "./status";
import { Button, cx, ErrorState, Notice, Panel, useErrorText, useToast } from "./ui";

export function ReviewPanel({ inc, evidence, onEvidence }: { inc: Detail; evidence: Evidence[]; onEvidence: (id: string) => void }) {
  const { t, lang } = useI18n();
  const { can } = useSession();
  const toast = useToast();
  const err = useErrorText();
  const qc = useQueryClient();
  const active = inc.reviews.find((r) => r.is_active);
  const [editing, setEditing] = useState(false);
  const [verdict, setVerdict] = useState("");
  const [rationale, setRationale] = useState("");
  const [steps, setSteps] = useState("");
  const [refs, setRefs] = useState<string[]>([]);
  const refresh = () => { for (const k of [["incident", inc.id], ["incidents"], ["metrics"], ["knowledge"], ["incident-audit", inc.id]]) qc.invalidateQueries({ queryKey: k }); };
  const save = useMutation({
    mutationFn: () => api(`/soc/incidents/${inc.id}/reviews`, { method: "POST", body: { verdict, rationale, verification_steps: steps.trim() || null, evidence_refs: refs } }),
    onSuccess: () => { setEditing(false); toast(t("review.savedSuggest")); refresh(); },
  });
  const flow = useMutation({
    mutationFn: (status: string) => api(`/soc/incidents/${inc.id}/workflow`, { method: "POST", body: { status } }),
    onSuccess: (_, s) => { toast(t(s === "resolved" ? "review.completed" : s === "open" ? "review.reopened" : "review.started")); refresh(); }, onError: (e) => toast(err(e), "error"),
  });
  const write = can("review:write");
  const form = write && (editing || !active);
  const valid = verdict && rationale.trim().length >= 10 && refs.length > 0;
  const canComplete = !!active && !inc.verdict_stale && !editing;
  const edit = () => {
    if (active) { setVerdict(active.verdict); setRationale(active.rationale); setSteps(active.verification_steps ?? ""); setRefs(active.evidence_refs.filter((r) => evidence.some((e) => e.ref === r))); }
    setEditing(true);
  };
  const submit = (e: FormEvent) => { e.preventDefault(); if (valid) save.mutate(); };

  return (
    <Panel title={t("review.title")} actions={<Workflow value={inc.workflow_status} />}>
      {inc.verdict_stale && <div className="mb-3"><Notice tone="warn">{t("incident.staleNotice", { v: inc.evidence_version })}</Notice></div>}
      {active && !editing && (
        <div className="mb-4">
          <p className="mb-1 font-medium"><Verdict value={active.verdict} /></p>
          <p className="max-w-[90ch] whitespace-pre-wrap [overflow-wrap:anywhere]">{active.rationale}</p>
          {active.verification_steps && <p className="mt-1.5 text-dim">{t("review.verificationLabel")}: {active.verification_steps}</p>}
          <p className="mt-2">{active.evidence_refs.map((r) => <Cite key={r} id={r} onOpen={onEvidence} />)}</p>
          <p className="mt-2 text-[13px] text-dim">{t("review.byline", { who: active.analyst, at: dateTime(active.created_at, lang) })}</p>
        </div>
      )}
      {!write && !active && <p className="text-dim">{t("review.readOnly")}</p>}
      {form && (
        <form onSubmit={submit} className="space-y-4">
          <fieldset><legend className="mb-1.5">{t("review.choose")}</legend>
            <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">{VERDICTS.map((v) => (
              <label key={v} className={cx("flex cursor-pointer items-start gap-2.5 rounded-control border px-3 py-2", verdict === v ? "border-accent bg-accent-soft" : "border-line hover:border-dim")}>
                <input type="radio" name="verdict" value={v} checked={verdict === v} onChange={() => setVerdict(v)} className="mt-0.5 size-4 accent-(--accent)" /><span>{t(`verdict.${v}`)}<span className="block text-[13px] text-dim">{t(`verdict.${v}.hint`)}</span></span>
              </label>))}</div>
          </fieldset>
          <div className="grid gap-x-6 gap-y-4 lg:grid-cols-2">
          <div className="space-y-4">
          <label className="block"><span className="mb-1.5 block">{t("review.rationale")}</span><textarea className="field h-24 py-2" value={rationale} onChange={(e) => setRationale(e.target.value)} maxLength={4000} aria-describedby="rat-hint" /><span id="rat-hint" className="text-[13px] text-dim">{t("review.rationaleHint")}</span></label>
          <label className="block"><span className="mb-1.5 block">{t("review.verification")}</span><textarea className="field h-16 py-2" value={steps} onChange={(e) => setSteps(e.target.value)} maxLength={4000} /></label>
          </div>
          <fieldset><legend className="mb-1.5">{t("review.evidence")}</legend>
            <div className="max-h-56 overflow-y-auto rounded-control border border-line p-2">
              {evidence.map((e) => <label key={e.id} className="flex items-center gap-2 px-1 py-1"><input type="checkbox" className="size-4 shrink-0 accent-(--accent)" checked={refs.includes(e.ref)} onChange={() => setRefs((x) => (x.includes(e.ref) ? x.filter((y) => y !== e.ref) : [...x, e.ref]))} /><span className="font-mono text-[12px]">{e.ref}</span><span className="truncate text-dim">{e.kind === "csv_row" ? e.source_ref.replace("attachment:", "") : e.label}</span></label>)}
            </div><span className="text-[13px] text-dim">{t("review.evidenceHint")}</span>
          </fieldset>
          </div>
          {save.isError && <ErrorState error={save.error} />}
          <div className="flex flex-wrap gap-2"><Button type="submit" variant="primary" busy={save.isPending} disabled={!valid}>{t("review.save")}</Button>{editing && <Button variant="ghost" onClick={() => setEditing(false)}>{t("common.cancel")}</Button>}</div>
        </form>
      )}
      {write && !editing && (
        <div className={cx("flex flex-wrap gap-2", form && "mt-4 border-t border-line pt-4")}>
          {inc.workflow_status === "open" && <Button onClick={() => flow.mutate("reviewing")} busy={flow.isPending}><Play size={14} aria-hidden />{t("review.start")}</Button>}
          {inc.workflow_status !== "resolved" ? <Button variant={canComplete ? "primary" : "default"} onClick={() => flow.mutate("resolved")} busy={flow.isPending} disabled={!canComplete} title={canComplete ? undefined : t("review.needVerdict")}><CheckCheck size={15} aria-hidden />{t("review.complete")}</Button>
            : <Button onClick={() => flow.mutate("open")} busy={flow.isPending}><RotateCcw size={14} aria-hidden />{t("review.reopen")}</Button>}
          {active && <Button variant="ghost" onClick={edit}>{t("review.update")}</Button>}
        </div>
      )}
      {inc.reviews.length > 1 && (
        <details className="mt-4 border-t border-line pt-3"><summary className="cursor-pointer text-dim hover:text-ink">{t("review.history")} ({inc.reviews.length})</summary>
          <ol className="mt-3 space-y-3">{inc.reviews.map((r) => <li key={r.id}><p className="flex flex-wrap gap-x-2"><span className="text-dim">{t("review.versionN", { v: r.version })}</span><Verdict value={r.verdict} />{!r.is_active && <span className="text-dim">{t("review.superseded")}</span>}</p><p className="[overflow-wrap:anywhere]">{r.rationale}</p><p className="text-[13px] text-dim">{t("review.byline", { who: r.analyst, at: dateTime(r.created_at, lang) })}</p></li>)}</ol></details>
      )}
    </Panel>
  );
}
