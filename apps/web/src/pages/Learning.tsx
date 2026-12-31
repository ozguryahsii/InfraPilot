import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Pencil, Search, Undo2 } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { VERDICTS } from "../components/charts";
import { PageTitle } from "../components/Shell";
import { Verdict } from "../components/status";
import { Button, Dialog, Empty, ErrorState, Loading, Pagination, Panel, Tabs, useErrorText, useToast } from "../components/ui";
import { api, query, type Schemas } from "../lib/api";
import { dateTime } from "../lib/format";
import { useCode, useI18n } from "../lib/i18n";
import { useSession } from "../lib/session";

type K = Schemas["KnowledgeOut"];
const STATUS = ["suggested", "approved", "revoked", "superseded"] as const;

function Item({ k }: { k: K }) {
  const { t, lang } = useI18n();
  const code = useCode();
  const { can } = useSession();
  const toast = useToast();
  const err = useErrorText();
  const qc = useQueryClient();
  const [edit, setEdit] = useState<string | null>(null);
  const [confirm, setConfirm] = useState(false);
  const act = useMutation({
    mutationFn: (b: { action: string; body?: string }) => api(`/soc/knowledge/${k.id}`, { method: "POST", body: b }),
    onSuccess: (_, b) => { setEdit(null); setConfirm(false); toast(t(b.action === "approve" ? "learn.approvedToast" : b.action === "revoke" ? "learn.revokedToast" : "common.saved")); qc.invalidateQueries({ queryKey: ["knowledge"] }); qc.invalidateQueries({ queryKey: ["metrics"] }); qc.invalidateQueries({ queryKey: ["similar"] }); },
    onError: (e) => toast(err(e), "error"),
  });
  const open = k.status === "suggested" || k.status === "revoked";
  return (
    <li className="p-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2"><h2 className="font-medium">{k.title}</h2><Verdict value={k.verdict} /></div>
      <p className="mb-2.5 flex flex-wrap gap-x-4 text-[13px] text-dim"><Link to={`/soc/incidents/${k.incident_id}`} className="text-accent hover:underline">{k.case_no}</Link><span>{code("event", k.event_type)}</span>{k.process_name && <span>{k.process_name}</span>}<span>{t("learn.reviewVersion", { v: k.review_version, n: k.review_versions })}</span></p>
      {edit === null ? <p className="max-w-[80ch] whitespace-pre-wrap [overflow-wrap:anywhere]">{k.body}</p> : (
        <form onSubmit={(e) => { e.preventDefault(); act.mutate({ action: "edit", body: edit }); }}><textarea aria-label={t("learn.body")} className="field h-28 py-2" value={edit} maxLength={8000} onChange={(e) => setEdit(e.target.value)} />
          <div className="mt-2 flex gap-2"><Button small type="submit" variant="primary" busy={act.isPending} disabled={!edit.trim()}>{t("common.save")}</Button><Button small variant="ghost" onClick={() => setEdit(null)}>{t("common.cancel")}</Button></div></form>
      )}
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <p className="mr-auto text-[13px] text-dim">{t("learn.by", { who: k.analyst })}{k.decided_by && `. ${t(k.status === "revoked" ? "learn.revoked" : "learn.approved")}: ${t("learn.decidedBy", { who: k.decided_by, at: dateTime(k.decided_at, lang) })}`}{k.used_in > 0 && `. ${t("learn.usedIn", { n: k.used_in })}`}</p>
        {can("knowledge:decide") && edit === null && (
          <>
            {open && <Button small variant="ghost" onClick={() => setEdit(k.body)}><Pencil size={14} aria-hidden />{t("common.edit")}</Button>}
            {(k.status === "suggested" || k.status === "approved") && <Button small onClick={() => setConfirm(true)}><Undo2 size={14} aria-hidden />{t("learn.revoke")}</Button>}
            {open && <Button small variant="primary" busy={act.isPending} onClick={() => act.mutate({ action: "approve" })}><Check size={14} aria-hidden />{t("learn.approve")}</Button>}
          </>
        )}
      </div>
      {confirm && <Dialog title={t("learn.revokeTitle")} onClose={() => setConfirm(false)}><p className="mb-5">{t("learn.revokeBody")}</p><div className="flex gap-2"><Button variant="danger" busy={act.isPending} onClick={() => act.mutate({ action: "revoke" })}>{t("learn.revoke")}</Button><Button variant="ghost" onClick={() => setConfirm(false)}>{t("common.cancel")}</Button></div></Dialog>}
    </li>
  );
}

export function Learning() {
  const { t, lang } = useI18n();
  const [sp, setSp] = useSearchParams();
  const status = STATUS.find((s) => s === sp.get("status")) ?? "approved";
  const page = Math.max(1, Number(sp.get("page")) || 1);
  const set = (k: string, v: string) => { const n = new URLSearchParams(location.search); if (v) n.set(k, v); else n.delete(k); if (k !== "page") n.delete("page"); setSp(n, { replace: true }); };
  const [q, setQ] = useState(sp.get("q") ?? "");
  useEffect(() => { if (q === (sp.get("q") ?? "")) return; const id = setTimeout(() => set("q", q), 300); return () => clearTimeout(id); });
  const list = useQuery({ queryKey: ["knowledge", sp.toString()], placeholderData: (p) => p, queryFn: () => api<Schemas["KnowledgePage"]>(`/soc/knowledge${query({ status, q: sp.get("q"), verdict: sp.get("verdict"), page })}`) });
  const d = list.data;
  return (
    <>
      <PageTitle title={t("learn.title")} />
      <p className="-mt-2 mb-4 max-w-[80ch] text-dim">{t("learn.intro")} {t("learn.editHint")}{d?.last_feedback_at && ` ${t("learn.last")}: ${dateTime(d.last_feedback_at, lang)}.`}</p>
      <Tabs label={t("learn.title")} value={status} onChange={(s) => set("status", s)} tabs={STATUS.map((s) => ({ id: s, label: t(`learn.${s}`), count: s === "approved" ? d?.approved : s === "suggested" ? d?.suggested : undefined }))} />
      <div role="tabpanel" id="tabpanel" aria-labelledby={`tab-${status}`} className="pt-4">
        <div className="mb-4 flex flex-wrap gap-2">
          <div className="relative w-full sm:w-80"><Search size={15} className="absolute top-2.5 left-3 text-dim" aria-hidden /><input type="search" className="field bg-panel pl-9" aria-label={t("learn.search")} placeholder={t("learn.search")} value={q} onChange={(e) => setQ(e.target.value)} /></div>
          <select aria-label={t("col.verdict")} className="h-9 rounded-control border border-line bg-panel px-3" value={sp.get("verdict") ?? ""} onChange={(e) => set("verdict", e.target.value)}><option value="">{t("col.verdict")}: {t("common.all")}</option>{VERDICTS.map((v) => <option key={v} value={v}>{t(`verdict.${v}`)}</option>)}</select>
        </div>
        <Panel flush>{list.isPending ? <Loading /> : list.isError ? <div className="p-4"><ErrorState error={list.error} retry={list.refetch} /></div> : <>{d!.items.length ? <ul className="divide-y divide-line">{d!.items.map((k) => <Item key={k.id} k={k} />)}</ul> : <Empty title={t("learn.empty")}>{t("learn.emptyHint")}</Empty>}<Pagination page={page} size={d!.page_size} total={d!.total} onPage={(p) => set("page", String(p))} /></>}</Panel>
      </div>
    </>
  );
}
