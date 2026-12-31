import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, CircleHelp, KeyRound, LogIn, RefreshCw, RotateCw, Search, X } from "lucide-react";
import { type FormEvent, type ReactNode, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { AuditTable } from "../components/AuditTable";
import { useCopilot, useOneDrive } from "../components/FetchCases";
import { PageTitle, useSources, useTheme } from "../components/Shell";
import { Button, cx, Empty, ErrorState, Loading, Notice, Pagination, Panel, Tabs, Td, Th, useErrorText, useToast } from "../components/ui";
import { api, query, type Schemas } from "../lib/api";
import { dateTime } from "../lib/format";
import { useCode, useI18n } from "../lib/i18n";
import { useSession } from "../lib/session";

const Row = ({ label, children }: { label: string; children: ReactNode }) => <div className="min-w-0"><dt className="text-[13px] text-dim">{label}</dt><dd className="[overflow-wrap:anywhere]">{children}</dd></div>;
const q2 = <T,>(x: { isPending: boolean; isError: boolean; error: unknown; data?: T; refetch: () => void }, f: (d: T) => ReactNode) => (x.isPending ? <Loading /> : x.isError ? <ErrorState error={x.error} retry={x.refetch} /> : f(x.data as T));

const GUID = "[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}";
type Conn = NonNullable<Schemas["SourceOut"]["connection"]>;
/** Entra ve klasör kimlikleri. Sır alanı bilinçli olarak yoktur. */
function ConnectionForm({ s, onDone }: { s: Schemas["SourceOut"]; onDone: () => void }) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const c = s.connection;
  const [f, setF] = useState({ client_id: c?.client_id ?? "", tenant_id: c?.tenant_id ?? "", drive_id: c?.drive_id ?? "", folder_id: c?.folder_id ?? "", outside_item_id: c?.outside_item_id ?? "", senders: c?.senders.join("\n") ?? "", auto_sync: !!c?.auto_sync, auto_analyze: !!c?.auto_analyze });
  const save = useMutation({
    mutationFn: () => api(`/soc/sources/${s.id}/connection`, { method: "PUT", body: { ...f, outside_item_id: f.outside_item_id.trim() || null, senders: f.senders.split("\n").map((x) => x.trim()).filter(Boolean) } satisfies Conn }),
    onSuccess: () => { toast(t("common.saved")); ["sources", "onedrive"].forEach((k) => qc.invalidateQueries({ queryKey: [k] })); onDone(); },
  });
  const field = (k: "client_id" | "tenant_id" | "drive_id" | "folder_id" | "outside_item_id", pattern: string, title: string) => <label className="block"><span className="mb-1.5 block">{t(`form.${k}`)}</span><input className="field font-mono text-[13px]" required={k !== "outside_item_id"} pattern={pattern} title={title} autoComplete="off" spellCheck={false} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value.trim() })} /><span className="text-[13px] text-dim">{t(`form.${k}.hint`)}</span></label>;
  return (
    <form className="mt-4 max-w-2xl space-y-4 border-t border-line pt-4" onSubmit={(e: FormEvent) => { e.preventDefault(); save.mutate(); }}>
      <p className="text-dim">{t("form.intro")}</p>
      {field("client_id", GUID, t("form.guid"))}{field("tenant_id", GUID, t("form.guid"))}
      {field("drive_id", "[A-Za-z0-9!_.\\-]{3,300}", t("form.item"))}{field("folder_id", "[A-Za-z0-9!_.\\-]{3,300}", t("form.item"))}{field("outside_item_id", "[A-Za-z0-9!_.\\-]{3,300}", t("form.item"))}
      <label className="block"><span className="mb-1.5 block">{t("form.senders")}</span><textarea className="field h-20 py-2" required value={f.senders} onChange={(e) => setF({ ...f, senders: e.target.value })} /><span className="text-[13px] text-dim">{t("form.senders.hint")}</span></label>
      {(["auto_sync", "auto_analyze"] as const).map((k) => <label key={k} className="flex items-start gap-2"><input type="checkbox" className="mt-0.5 size-4 accent-(--accent)" checked={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.checked })} /><span>{t(`form.${k}`)}<span className="block text-[13px] text-dim">{t(`form.${k}.hint`)}</span></span></label>)}
      {save.isError && <ErrorState error={save.error} />}
      <div className="flex gap-2"><Button type="submit" variant="primary" busy={save.isPending}>{t("common.save")}</Button><Button variant="ghost" onClick={onDone}>{t("common.cancel")}</Button></div>
    </form>
  );
}

function SourceCard({ s }: { s: Schemas["SourceOut"] }) {
  const { t, lang } = useI18n();
  const code = useCode();
  const { can } = useSession();
  const toast = useToast();
  const err = useErrorText();
  const qc = useQueryClient();
  const onError = (e: unknown) => toast(err(e), "error");
  const refresh = () => qc.invalidateQueries({ queryKey: ["sources"] });
  const test = useMutation({ mutationFn: () => api<Schemas["SourceOut"]>(`/soc/sources/${s.id}/test`, { method: "POST" }), onSuccess: (r) => { toast(t("conn.tested", { health: code("health", r.health) }), r.health === "connected" ? "ok" : "error"); refresh(); }, onError });
  const sync = useMutation({ mutationFn: () => api<Schemas["JobRef"]>(`/soc/sources/${s.id}/sync`, { method: "POST" }), onSuccess: (r) => { toast(t(r.queued ? "conn.synced" : "conn.syncing")); setTimeout(() => { refresh(); qc.invalidateQueries({ queryKey: ["incidents"] }); qc.invalidateQueries({ queryKey: ["metrics"] }); }, 3000); }, onError });
  const upd = useMutation({ mutationFn: (b: object) => api(`/soc/sources/${s.id}`, { method: "PATCH", body: b }), onSuccess: () => { toast(t("common.saved")); refresh(); }, onError });
  const graph = s.kind === "graph";
  const { state: od, connect, leave } = useOneDrive();
  const own = s.own_signin;
  const [edit, setEdit] = useState(false);
  const editable = graph && can("source:manage") && s.connection_locked !== "server";
  const checks = (s.last_test?.checks ?? []) as { name: string; ok: boolean | null; code?: string }[];
  return (
    <Panel title={s.name} actions={<span className={cx("inline-flex items-center gap-1.5", s.health === "error" || s.health === "permission_required" ? "text-danger-ink" : s.health === "connected" ? "" : "text-dim")}>{s.health === "connected" ? <Check size={15} className="text-ok" aria-hidden /> : s.health === "not_configured" ? <CircleHelp size={15} aria-hidden /> : <X size={15} aria-hidden />}{code("health", s.health)}</span>}>
      <p className="mb-4 max-w-[75ch] text-dim">{t(own ? "conn.ownIntro" : graph ? "conn.graphIntro" : "conn.mockIntro")}</p>
      {s.health_detail && s.health !== "connected" && <div className="mb-4"><Notice tone="warn">{s.health_detail}</Notice></div>}
      {editable && s.connection_locked === "pseudonym_key" && <div className="mb-4"><Notice>{t("form.needKey")}</Notice></div>}
      {s.pending_demo_items && <div className="mb-4"><Notice>{t("conn.pending")}</Notice></div>}
      <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2 lg:grid-cols-3">
        {graph && <><Row label={t("conn.access")}>{t(own ? "conn.accessOwn" : "conn.accessValue")}</Row>{["tenant", "drive", "folder"].map((k) => <Row key={k} label={t(`conn.${k}`)}>{s.identifiers[k] || <span className="text-dim">{t("health.not_configured")}</span>}</Row>)}</>}
        <Row label={t("conn.last")}>{dateTime(s.last_sync_at, lang) || t("common.never")}</Row><Row label={t("conn.lastOk")}>{dateTime(s.last_success_at, lang) || t("common.never")}</Row>
        {own && !s.auto_sync ? <Row label={t("conn.interval")}>{t("conn.manual")}</Row> : <Row label={t("conn.interval")}>{can("source:manage") ? <select aria-label={t("conn.interval")} className="mt-0.5 h-8 rounded-control border border-line bg-bg px-2" value={s.poll_seconds} disabled={upd.isPending} onChange={(e) => upd.mutate({ poll_seconds: +e.target.value })}>{[...new Set([120, 180, 240, 300, s.poll_seconds])].sort((a, b) => a - b).map((n) => <option key={n} value={n}>{t("conn.seconds", { n })}</option>)}</select> : t("conn.seconds", { n: s.poll_seconds })}</Row>}
        {own && <Row label={t("conn.analysis")}>{t(s.auto_analyze ? "conn.analysisAuto" : "conn.analysisManual")}</Row>}
      </dl>
      {s.last_test && <div className="mt-4 border-t border-line pt-3"><p className="text-dim">{t("conn.testResult")}: {dateTime(String(s.last_test.at), lang)}</p>
        <ul className="mt-1.5 space-y-1">{checks.map((c) => <li key={c.name} className="flex flex-wrap items-center gap-2">{c.ok ? <Check size={15} className="text-ok" aria-hidden /> : c.ok === false ? <X size={15} className="text-danger-ink" aria-hidden /> : <CircleHelp size={15} className="text-dim" aria-hidden />}{code("check", c.name)}<span className="text-dim">{t(c.ok ? "check.ok" : c.ok === false ? "check.fail" : "check.unknown")}{c.code && !c.ok ? `, ${code("err", c.code)}` : ""}</span></li>)}</ul></div>}
      <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-line pt-4">
        {own && can("job:retry") && od && !od.signed_in && <Button variant="primary" onClick={() => connect.mutate()} busy={connect.isPending}><LogIn size={14} aria-hidden />{t("onedrive.connect")}</Button>}
        {can("source:manage") && (!graph || !editable || own) && (!own || od?.signed_in) && <Button onClick={() => test.mutate()} busy={test.isPending}>{t("conn.test")}</Button>}
        {can("job:retry") && (!graph || !editable || own) && (!own || od?.signed_in) && <Button onClick={() => sync.mutate()} busy={sync.isPending} disabled={!s.enabled || (!own && s.health === "not_configured")}><RefreshCw size={14} aria-hidden />{t("conn.sync")}</Button>}
        {editable && !edit && <Button variant={own ? "default" : "primary"} disabled={s.connection_locked === "pseudonym_key"} onClick={() => setEdit(true)}>{t(own ? "form.edit" : "form.open")}</Button>}
        {own && od?.signed_in && <span className="flex flex-wrap items-center gap-x-3 text-[13px] text-dim"><span className="[overflow-wrap:anywhere]">{t("onedrive.account", { name: od.account ?? "" })}</span><button type="button" className="text-accent hover:underline" onClick={() => leave.mutate()}>{t("onedrive.leave")}</button></span>}
        <label className="ml-auto flex items-center gap-2"><input type="checkbox" className="size-4 accent-(--accent)" checked={s.enabled} disabled={!can("source:manage") || upd.isPending} onChange={(e) => upd.mutate({ enabled: e.target.checked })} />{t(own ? "conn.sourceOn" : "conn.enabled")}</label>
      </div>
      {edit && <ConnectionForm s={s} onDone={() => setEdit(false)} />}
    </Panel>
  );
}
function Connections() { return <div className="space-y-5">{q2(useSources(), (d) => d.map((s) => <SourceCard key={s.id} s={s} />))}</div>; }

function CopilotSignIn() {
  const { t } = useI18n();
  const { can } = useSession();
  const { state, connect, leave } = useCopilot();
  if (!state || !can("incident:reprocess")) return null;
  return <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-2">{state.signed_in ? <><span className="text-dim [overflow-wrap:anywhere]">{t("copilot.account", { name: state.account ?? "" })}</span><button type="button" className="text-accent hover:underline" onClick={() => leave.mutate()}>{t("copilot.leave")}</button></> : <Button small variant="primary" onClick={() => connect.mutate()} busy={connect.isPending}><LogIn size={14} aria-hidden />{t("copilot.connect")}</Button>}</div>;
}
function Provider({ p }: { p: Schemas["ProviderOut"] }) {
  const { t, lang } = useI18n();
  const code = useCode();
  const { can } = useSession();
  const toast = useToast();
  const qc = useQueryClient();
  const copilot = p.provider === "copilot";
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ model: p.model, endpoint: p.endpoint ?? "", secret_ref: p.secret_ref ?? "", tenant_id: p.tenant_id ?? "", client_id: p.client_id ?? "", egress_approved: p.egress_approved, approval_note: p.approval_note ?? "" });
  const save = useMutation({
    mutationFn: (activate: boolean) => api(`/ai/providers/${p.provider}`, { method: "PUT", body: activate ? { activate } : { ...(copilot ? { tenant_id: f.tenant_id, client_id: f.client_id } : { model: f.model }), ...(p.provider === "openai_compatible" && { endpoint: f.endpoint }), ...(f.secret_ref && { secret_ref: f.secret_ref }), egress_approved: f.egress_approved, ...(f.approval_note && { approval_note: f.approval_note }) } }),
    onSuccess: (_, a) => { toast(t(a ? "prov.activated" : "common.saved")); if (!a) setOpen(false); ["providers", "copilot"].forEach((k) => qc.invalidateQueries({ queryKey: [k] })); },
  });
  const manage = can("provider:manage") && p.available;
  const inp = (k: "model" | "endpoint" | "secret_ref" | "approval_note", label: string, hint?: string) => <label className="block"><span className="mb-1.5 block">{label}</span><input className="field" value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} />{hint && <span className="text-[13px] text-dim">{hint}</span>}</label>;
  const guid = (k: "client_id" | "tenant_id") => <label className="block"><span className="mb-1.5 block">{t(`form.${k}`)}</span><input className="field font-mono text-[13px]" required pattern={GUID} title={t("form.guid")} autoComplete="off" spellCheck={false} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value.trim() })} /></label>;
  return (
    <li className="p-4">
      <div className="flex flex-wrap items-center gap-2"><h3 className="font-medium">{code("prov", p.provider)}</h3>{p.model && !copilot && <span className="text-dim">{p.model}</span>}
        <span className="ml-auto">{p.is_active ? <span className="inline-flex items-center gap-1.5"><Check size={15} className="text-ok" aria-hidden />{t("prov.active")}</span> : !p.available ? <span className="text-dim">{t("prov.unavailable")}</span> : null}</span></div>
      {p.available && <p className="max-w-[75ch] text-dim">{t(`prov.${p.provider}.desc`)}</p>}
      {p.approved_at && p.egress_approved && <p className="mt-1.5 text-dim">{t("prov.note")}: {p.approval_note}, {dateTime(p.approved_at, lang)}</p>}
      {p.available && !p.is_active && p.blockers.length > 0 && <div className="mt-2"><p className="text-[13px] text-dim">{t("prov.blockers")}</p><ul className="list-disc pl-4">{p.blockers.map((b) => <li key={b}>{code("block", b)}</li>)}</ul></div>}
      {manage && (
        <div className="mt-3 flex flex-wrap gap-2">
          {p.external && <Button small aria-expanded={open} onClick={() => setOpen(!open)}>{t("prov.configure")}</Button>}
          {!p.is_active && <Button small variant={p.blockers.length ? "default" : "primary"} disabled={p.blockers.length > 0} busy={save.isPending && save.variables} onClick={() => save.mutate(true)}>{t("prov.activate")}</Button>}
        </div>
      )}
      {copilot && p.is_active && <CopilotSignIn />}
      {open && (
        <form className="mt-4 max-w-xl space-y-4" onSubmit={(e: FormEvent) => { e.preventDefault(); save.mutate(false); }}>
          {copilot && <>{guid("client_id")}{guid("tenant_id")}</>}
          {!copilot && inp("model", t("prov.model"))}{p.provider === "openai_compatible" && inp("endpoint", t("prov.endpoint"))}{!copilot && inp("secret_ref", t("prov.secretRef"), t("prov.secretHint"))}
          {!copilot && <p className="flex items-center gap-1.5 text-dim"><KeyRound size={14} aria-hidden />{t(p.secret_present ? "prov.secretPresent" : "prov.secretAbsent")}</p>}
          <label className="flex items-start gap-2"><input type="checkbox" className="mt-0.5 size-4 accent-(--accent)" checked={f.egress_approved} onChange={(e) => setF({ ...f, egress_approved: e.target.checked })} />{t("prov.approve")}</label>
          {f.egress_approved && inp("approval_note", t("prov.note"), t("prov.noteHint"))}
          <Button type="submit" variant="primary" busy={save.isPending} disabled={f.egress_approved && f.approval_note.trim().length < 10}>{t("common.save")}</Button>
        </form>
      )}
      {save.isError && <div className="mt-3"><ErrorState error={save.error} /></div>}
    </li>
  );
}
function Providers() {
  const x = useQuery({ queryKey: ["providers"], queryFn: () => api<Schemas["ProviderOut"][]>("/ai/providers") });
  return <Panel flush>{q2(x, (d) => <ul className="divide-y divide-line">{d.map((p) => <Provider key={p.provider + p.model + p.endpoint + p.egress_approved} p={p} />)}</ul>)}</Panel>;
}

type Pol = { disabled_classes: string[]; internal_domains: string[]; organization_terms: string[]; customer_terms: string[]; allow_public_ioc_egress: boolean };
function PolicyForm({ p }: { p: Schemas["PolicyOut"] }) {
  const { t } = useI18n();
  const code = useCode();
  const toast = useToast();
  const qc = useQueryClient();
  const s = p.settings as Pol;
  const [f, setF] = useState({ off: s.disabled_classes, internal_domains: s.internal_domains.join("\n"), organization_terms: s.organization_terms.join("\n"), customer_terms: s.customer_terms.join("\n"), ioc: s.allow_public_ioc_egress, ack: false });
  const lines = (x: string) => x.split("\n").map((l) => l.trim()).filter(Boolean);
  const save = useMutation({
    mutationFn: () => api<Schemas["PolicyOut"]>("/masking/policy", { method: "PUT", body: { disabled_classes: f.off, internal_domains: lines(f.internal_domains), organization_terms: lines(f.organization_terms), customer_terms: lines(f.customer_terms), allow_public_ioc_egress: f.ioc, acknowledge_risk: f.ack } }),
    onSuccess: (r) => { toast(t("mask.saved", { v: r.version })); qc.invalidateQueries({ queryKey: ["policy"] }); },
  });
  const weaker = f.off.some((c) => !s.disabled_classes.includes(c)) || (f.ioc && !s.allow_public_ioc_egress) || (["internal_domains", "organization_terms", "customer_terms"] as const).some((k) => s[k].some((v) => !lines(f[k]).includes(v)));
  return (
    <Panel title={t("mask.policy", { v: p.version })}>
      <form className="space-y-5" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
        <div><p className="mb-1 text-dim">{t("mask.mandatory")}</p><p>{p.mandatory_classes.map((c) => code("class", c)).join(", ")}</p></div>
        <fieldset><legend className="mb-1.5 text-dim">{t("mask.optional")}</legend><div className="grid gap-1 sm:grid-cols-2">{p.optional_classes.map((c) => <label key={c} className="flex items-center gap-2 py-0.5"><input type="checkbox" className="size-4 accent-(--accent)" checked={!f.off.includes(c)} onChange={(e) => setF({ ...f, off: e.target.checked ? f.off.filter((x) => x !== c) : [...f.off, c] })} />{code("class", c)}</label>)}</div></fieldset>
        <div className="grid gap-4 sm:grid-cols-3">{([["internal_domains", "mask.domains"], ["organization_terms", "mask.orgTerms"], ["customer_terms", "mask.customerTerms"]] as const).map(([k, l]) => <label key={k} className="block"><span className="mb-1.5 block">{t(l)}</span><textarea className="field h-24 py-2" value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} /><span className="text-[13px] text-dim">{t("mask.perLine")}</span></label>)}</div>
        <label className="flex items-start gap-2"><input type="checkbox" className="mt-0.5 size-4 accent-(--accent)" checked={f.ioc} onChange={(e) => setF({ ...f, ioc: e.target.checked })} />{t("mask.ioc")}</label>
        {weaker && <Notice tone="warn"><label className="flex items-start gap-2"><input type="checkbox" className="mt-0.5 size-4 accent-(--accent)" checked={f.ack} onChange={(e) => setF({ ...f, ack: e.target.checked })} />{t("mask.ack")}</label></Notice>}
        {save.isError && <ErrorState error={save.error} />}
        <div className="flex flex-wrap items-center gap-3"><Button type="submit" variant="primary" busy={save.isPending} disabled={weaker && !f.ack}>{t("mask.save")}</Button><span className="text-[13px] text-dim">{t("mask.saveHint")}</span></div>
      </form>
    </Panel>
  );
}
function MaskTest() {
  const { t } = useI18n();
  const code = useCode();
  const [text, setText] = useState(t("mask.sample"));
  const run = useMutation({ gcTime: 0, mutationFn: () => api<Schemas["MaskTestOut"]>("/masking/test", { method: "POST", body: { text } }) });
  const r = run.data;
  return (
    <Panel title={t("mask.test")}>
      <form onSubmit={(e) => { e.preventDefault(); run.mutate(); }}><label className="block"><span className="mb-1.5 block">{t("mask.testInput")}</span><textarea className="field h-28 py-2" value={text} maxLength={5000} onChange={(e) => setText(e.target.value)} /></label>
        <div className="mt-2 flex flex-wrap items-center gap-3"><Button type="submit" busy={run.isPending} disabled={!text.trim()}>{t("mask.run")}</Button><span className="text-[13px] text-dim">{t("mask.testHint")}</span></div></form>
      {run.isError && <div className="mt-3"><ErrorState error={run.error} /></div>}
      {r && <div className="mt-4 space-y-4" aria-live="polite">{[["mask.stored", r.masked], ["mask.egress", r.egress]].map(([k, v]) => <div key={k}><p className="mb-1 text-dim">{t(k)}</p><p className="rounded-control bg-bg p-3 whitespace-pre-wrap [overflow-wrap:anywhere]">{v}</p></div>)}
        <Notice tone={r.blocked_reasons.length ? "danger" : "info"}>{r.blocked_reasons.length ? `${t("mask.block")}: ${r.blocked_reasons.map((x) => code("residual", x.replace("residual:", ""))).join(", ")}` : t("mask.pass")}</Notice></div>}
    </Panel>
  );
}
function Masking() {
  const x = useQuery({ queryKey: ["policy"], queryFn: () => api<Schemas["PolicyOut"]>("/masking/policy") });
  return <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">{q2(x, (p) => <PolicyForm key={p.version} p={p} />)}<MaskTest /></div>;
}

function Jobs() {
  const { t, lang } = useI18n();
  const code = useCode();
  const { can } = useSession();
  const toast = useToast();
  const err = useErrorText();
  const qc = useQueryClient();
  const [problem, setProblem] = useState(true);
  const [page, setPage] = useState(1);
  const x = useQuery({ queryKey: ["jobs", problem, page], placeholderData: (p) => p, refetchInterval: 5000, queryFn: () => api<Schemas["JobPage"]>(`/soc/jobs${query({ problem, page })}`) });
  const retry = useMutation({ mutationFn: (id: string) => api<Schemas["JobRef"]>(`/soc/jobs/${id}/retry`, { method: "POST" }), onSuccess: (r) => { toast(t(r.queued ? "jobs.retried" : "jobs.inQueue")); qc.invalidateQueries({ queryKey: ["jobs"] }); }, onError: (e) => toast(err(e), "error") });
  const bad = (s?: string | null) => ["rejected", "quarantined", "failed"].includes(s ?? "");
  return (
    <Panel flush>
      <label className="flex items-center gap-2 border-b border-line p-4"><input type="checkbox" className="size-4 accent-(--accent)" checked={problem} onChange={(e) => { setProblem(e.target.checked); setPage(1); }} />{t("jobs.problems")}</label>
      {x.isError ? <div className="p-4"><ErrorState error={x.error} retry={x.refetch} /></div> : !x.data ? <Loading /> : <>
        {x.data.items.length ? <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={t("set.jobs")}><table className="w-full min-w-[820px]"><thead><tr className="border-b border-line"><Th className="pl-4">{t("jobs.kind")}</Th><Th>{t("jobs.item")}</Th><Th>{t("jobs.state")}</Th><Th>{t("jobs.reason")}</Th><Th>{t("jobs.attempts")}</Th><Th>{t("jobs.created")}</Th><Th /></tr></thead>
          <tbody>{x.data.items.map((j) => { const st = j.kind === "ingest" && bad(j.item_state) ? j.item_state! : j.state; const reason = (j.kind === "ingest" && bad(j.item_state) ? j.item_error : null) ?? j.last_error_code; return (
            <tr key={j.id} className="border-b border-line last:border-0"><Td className="pl-4">{code("job", j.kind)}</Td><Td className="max-w-72 [overflow-wrap:anywhere]">{j.case_no && j.incident_id ? <Link className="text-accent hover:underline" to={`/soc/incidents/${j.incident_id}`}>{j.case_no}</Link> : j.item_name ?? "–"}</Td><Td className={cx("whitespace-nowrap", bad(st) && "text-danger-ink")}>{code("state", st)}</Td><Td>{reason ? code("err", reason) : "–"}</Td><Td>{j.attempts}/{j.max_attempts}</Td><Td className="whitespace-nowrap text-dim">{dateTime(j.created_at, lang)}</Td>
              <Td className="text-right">{can("job:retry") && (j.state === "failed" || (j.kind === "ingest" && bad(j.item_state) && !j.incident_id)) && <Button small busy={retry.isPending && retry.variables === j.id} onClick={() => retry.mutate(j.id)}><RotateCw size={13} aria-hidden />{t("jobs.retry")}</Button>}</Td></tr>); })}</tbody></table></div>
          : <Empty title={t(problem ? "jobs.empty" : "jobs.emptyAll")} />}
        <Pagination page={page} size={x.data.page_size} total={x.data.total} onPage={setPage} /></>}
    </Panel>
  );
}

function Users() {
  const { t } = useI18n();
  const toast = useToast();
  const err = useErrorText();
  const qc = useQueryClient();
  const x = useQuery({ queryKey: ["users"], queryFn: () => api<Schemas["UserOut"][]>("/users") });
  const upd = useMutation({ mutationFn: ({ id, ...b }: { id: string; role?: string; raw_access?: boolean }) => api(`/users/${id}`, { method: "PATCH", body: b }), onSuccess: () => toast(t("users.saved")), onError: (e) => toast(err(e), "error"), onSettled: () => qc.invalidateQueries({ queryKey: ["users"] }) });
  return (
    <Panel flush><p className="border-b border-line p-4 text-dim">{t("users.hint")}</p>
      {q2(x, (d) => <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={t("set.users")}><table className="w-full min-w-[520px]"><thead><tr className="border-b border-line"><Th className="pl-4">{t("users.name")}</Th><Th>{t("users.role")}</Th><Th>{t("users.raw")}</Th></tr></thead><tbody>{d.map((u) => (
        <tr key={u.membership_id} className="border-b border-line last:border-0"><Td className="pl-4">{u.name}{u.is_self && <span className="ml-2 text-dim">{t("users.self")}</span>}</Td>
          <Td><select aria-label={`${t("users.role")}: ${u.name}`} className="h-8 rounded-control border border-line bg-bg px-2 disabled:opacity-60" disabled={u.is_self || upd.isPending} value={u.role} onChange={(e) => upd.mutate({ id: u.membership_id, role: e.target.value })}>{["viewer", "analyst", "admin"].map((r) => <option key={r} value={r}>{t(`role.${r}`)}</option>)}</select></Td>
          <Td><input type="checkbox" aria-label={`${t("users.raw")}: ${u.name}`} className="size-4 accent-(--accent)" checked={u.raw_access} disabled={u.is_self || upd.isPending} onChange={(e) => upd.mutate({ id: u.membership_id, raw_access: e.target.checked })} /></Td></tr>))}</tbody></table></div>)}</Panel>
  );
}

function Audit() {
  const { t } = useI18n();
  const [q, setQ] = useState("");
  const [term, setTerm] = useState("");
  const [page, setPage] = useState(1);
  useEffect(() => { const id = setTimeout(() => { setTerm(q); setPage(1); }, 300); return () => clearTimeout(id); }, [q]);
  const x = useQuery({ queryKey: ["audit", term, page], placeholderData: (p) => p, queryFn: () => api<Schemas["AuditPage"]>(`/audit${query({ q: term, page, page_size: 25 })}`) });
  return (
    <Panel flush><div className="border-b border-line p-4"><div className="relative max-w-sm"><Search size={15} className="absolute top-2.5 left-3 text-dim" aria-hidden /><input type="search" className="field pl-9" aria-label={t("audit.search")} placeholder={t("audit.search")} value={q} onChange={(e) => setQ(e.target.value)} /></div></div>
      {q2(x, (d) => <><AuditTable caseColumn rows={d.items} /><Pagination page={page} size={d.page_size} total={d.total} onPage={setPage} /></>)}</Panel>
  );
}

function Prefs() {
  const { t, lang, setLang } = useI18n();
  const [theme, setTheme] = useTheme();
  const group = (legend: string, name: string, value: string, opts: [string, string][], on: (v: string) => void) => <fieldset className="mb-4"><legend className="mb-1.5 text-dim">{legend}</legend><div className="flex gap-2">{opts.map(([v, l]) => <label key={v} className={cx("flex cursor-pointer items-center gap-2 rounded-control border px-3 py-2", value === v ? "border-accent bg-accent-soft" : "border-line")}><input type="radio" name={name} className="accent-(--accent)" checked={value === v} onChange={() => on(v)} />{l}</label>)}</div></fieldset>;
  return <Panel title={t("set.prefs")}>{group(t("prefs.theme"), "theme", theme, [["dark", t("prefs.dark")], ["light", t("prefs.light")]], setTheme)}{group(t("prefs.lang"), "lang", lang, [["tr", "Türkçe"], ["en", "English"]], (v) => setLang(v as "tr" | "en"))}<p className="text-dim">{t("prefs.hint")}</p></Panel>;
}

const TABS: { id: string; perm?: string; el: () => ReactNode }[] = [
  { id: "connections", el: Connections }, { id: "ai", el: Providers }, { id: "masking", perm: "policy:manage", el: Masking }, { id: "jobs", perm: "job:read", el: Jobs }, { id: "users", perm: "user:manage", el: Users }, { id: "audit", perm: "audit:read", el: Audit }, { id: "prefs", el: Prefs },
];
export function Settings() {
  const { t } = useI18n();
  const { tab = "connections" } = useParams();
  const { can } = useSession();
  const nav = useNavigate();
  const allowed = TABS.filter((x) => !x.perm || can(x.perm));
  const cur = allowed.find((x) => x.id === tab);
  const El = cur?.el;
  return (
    <>
      <PageTitle title={t("set.title")} />
      <Tabs label={t("set.title")} value={cur?.id ?? allowed[0].id} onChange={(id) => nav(`/settings/${id}`, { replace: true })} tabs={allowed.map((x) => ({ id: x.id, label: t(`set.${x.id}`) }))} />
      <div role="tabpanel" id="tabpanel" aria-labelledby={`tab-${cur?.id ?? allowed[0].id}`} className="pt-5">{El ? <El /> : <Empty title={t("common.noPermission")}>{t("common.noPermissionHint")}</Empty>}</div>
    </>
  );
}
