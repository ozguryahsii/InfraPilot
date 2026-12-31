import { useMutation } from "@tanstack/react-query";
import { ChevronRight, LockKeyhole } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api, type Evidence, type Schemas } from "../lib/api";
import { bytes, dateTime, num } from "../lib/format";
import { useCode, useI18n } from "../lib/i18n";
import { Button, cx, Dialog, ErrorState, Notice, Td, Th } from "./ui";

/** Kanıt atfı: tıklanınca ilgili satıra gider ve vurgular. */
export function Cite({ id, onOpen }: { id: string; onOpen: (id: string) => void }) {
  const { t } = useI18n();
  return <button type="button" onClick={() => onOpen(id)} aria-label={`${t("evidence.ref")} ${id}`} className="mx-0.5 inline-flex h-[21px] items-center rounded-[5px] border border-accent/50 bg-accent-soft px-1.5 align-baseline font-mono text-[12px] leading-none text-ink hover:border-accent">{id}</button>;
}
export function WithCites({ text, onOpen }: { text: string; onOpen: (id: string) => void }) {
  return <>{text.replace(/\((E-\d{3,}(?:, ?E-\d{3,})*)\)/g, "$1").split(/(E-\d{3,})/g).map((p, i) => (/^E-\d{3,}$/.test(p) ? <Cite key={i} id={p} onOpen={onOpen} /> : p))}</>;
}

type Agg = {
  totals?: Record<string, { value: number | null; complete: boolean; invalid_rows: number }>; row_count?: number; duplicate_rows?: number; first_time?: string | null; last_time?: string | null;
  top_flows?: { src_ip: string; dst_ip: string; flows: number; bytes_sent?: number | null; bytes_received?: number | null }[];
};

function Total({ v }: { v?: { value: number | null; complete: boolean; invalid_rows: number } }) {
  const { t, lang } = useI18n();
  if (!v || v.value === null) return <span className="text-dim">{t("evidence.uncomputable")}</span>;
  return <span title={`${num(v.value, lang)} byte`}>{bytes(v.value, lang)}{!v.complete && <span className="block text-[13px] text-dim">{t("evidence.partial", { n: v.invalid_rows })}</span>}</span>;
}

function Aggregate({ data }: { data: Agg }) {
  const { t, lang } = useI18n();
  const at = (s?: string | null) => (s ? dateTime(s, lang) : <span className="text-dim">{t("evidence.uncomputable")}</span>);
  const b = (n?: number | null) => (n === null || n === undefined ? t("evidence.uncomputable") : bytes(n, lang));
  return (
    <>
      <dl className="grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-3">
        {[["evidence.rowCount", num(data.row_count ?? 0, lang)], ["evidence.first", at(data.first_time)], ["evidence.last", at(data.last_time)], ["evidence.duplicates", num(data.duplicate_rows ?? 0, lang)],
          ...(data.totals?.bytes_sent ? [["evidence.sent", <Total key="s" v={data.totals.bytes_sent} />]] : []), ...(data.totals?.bytes_received ? [["evidence.received", <Total key="r" v={data.totals.bytes_received} />]] : [])]
          .map(([k, v]) => <div key={k as string}><dt className="text-[13px] text-dim">{t(k as string)}</dt><dd className="font-medium">{v}</dd></div>)}
      </dl>
      {!!data.top_flows?.length && (
        <div className="mt-4 overflow-x-auto" tabIndex={0} role="region" aria-label={t("evidence.flows")}>
          <p className="mb-1 text-[13px] text-dim">{t("evidence.flows")}</p>
          <table className="w-full min-w-[480px]"><thead><tr className="border-b border-line"><Th className="pl-0">{t("evidence.srcIp")}</Th><Th>{t("evidence.dstIp")}</Th><Th className="text-right">{t("evidence.flowCount")}</Th><Th className="text-right">{t("evidence.sent")}</Th><Th className="text-right">{t("evidence.received")}</Th></tr></thead>
            <tbody>{data.top_flows.map((f, i) => <tr key={i} className="border-b border-line last:border-0"><Td className="py-1.5 pl-0">{f.src_ip}</Td><Td className="py-1.5">{f.dst_ip}</Td><Td className="py-1.5 text-right">{f.flows}</Td><Td className="py-1.5 text-right">{b(f.bytes_sent)}</Td><Td className="py-1.5 text-right">{b(f.bytes_received)}</Td></tr>)}</tbody></table>
        </div>
      )}
    </>
  );
}

export function EvidenceView({ rows, focus }: { rows: Evidence[]; focus: string | null }) {
  const { t } = useI18n();
  const code = useCode();
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!focus) return;
    const el = box.current?.querySelector<HTMLElement>(`[data-ref="${CSS.escape(focus)}"]`);
    el?.scrollIntoView?.({ block: "center", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
    el?.focus({ preventScroll: true });
  }, [focus, rows]);
  const hot = (r: Evidence) => cx("scroll-mt-20 outline-none", r.ref === focus && "bg-accent-soft shadow-[inset_3px_0_0_var(--accent)]");
  const id = (r: Evidence) => <span className="font-mono text-[12px] whitespace-nowrap text-dim" title={`${t("evidence.hash")}: ${r.row_hash}`}>{r.ref}</span>;
  const csv = new Map<string, Evidence[]>();
  rows.filter((r) => r.kind === "csv_row").forEach((r) => csv.set(`${r.label}@${r.evidence_version}`, [...(csv.get(`${r.label}@${r.evidence_version}`) ?? []), r]));

  return (
    <div ref={box} className="divide-y divide-line">
      {rows.filter((r) => r.kind !== "csv_row").map((r) => (
        <article key={r.id} data-ref={r.ref} tabIndex={-1} className={cx("p-4", hot(r))}>
          <h3 className="mb-2.5 flex items-center gap-2.5 font-medium">{r.kind === "csv_aggregate" ? `${t("evidence.aggregate")}: ${r.label}` : r.kind === "fields" ? t("evidence.fields") : r.label}{id(r)}</h3>
          {r.kind === "text" ? <p className="max-w-[75ch] whitespace-pre-wrap [overflow-wrap:anywhere]">{String(r.data.text ?? "")}</p>
            : r.kind === "csv_aggregate" ? <Aggregate data={r.data as Agg} />
              : <dl className="grid gap-x-6 gap-y-2 sm:grid-cols-2">{Object.entries(r.data).map(([k, v]) => <div key={k} className="min-w-0"><dt className="text-[13px] text-dim">{code("field", k)}</dt><dd className="[overflow-wrap:anywhere]">{String(v)}</dd></div>)}</dl>}
        </article>
      ))}
      {[...csv].map(([key, list]) => {
        const cols = [...new Set(list.flatMap((r) => Object.keys(r.data)))];
        return (
          <article key={key} className="py-4">
            <h3 className="px-4 font-medium">{t("evidence.rows")}: {list[0].label}</h3><p className="mb-2 px-4 text-[13px] text-dim">{t("evidence.rowsHint")}</p>
            <div className="max-h-[480px] overflow-auto" tabIndex={0} role="region" aria-label={`${t("evidence.rows")}: ${list[0].label}`}>
              <table className="w-full"><thead className="sticky top-0 bg-panel"><tr className="border-b border-line"><Th className="pl-4">{t("evidence.ref")}</Th>{cols.map((c) => <Th key={c}>{code("field", c)}</Th>)}</tr></thead>
                <tbody>{list.map((r) => <tr key={r.id} data-ref={r.ref} tabIndex={-1} className={cx("border-b border-line last:border-0", hot(r))}><Td className="py-1.5 pl-4">{id(r)}</Td>{cols.map((c) => <Td key={c} className="py-1.5 whitespace-nowrap">{r.data[c] === undefined || r.data[c] === "" ? <span className="text-dim">–</span> : String(r.data[c])}</Td>)}</tr>)}</tbody></table>
            </div>
          </article>
        );
      })}
    </div>
  );
}

export function RawButton({ id, version }: { id: string; version?: number }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const raw = useMutation({ gcTime: 0, mutationFn: () => api<Schemas["RawOut"]>(`/soc/incidents/${id}/raw`, { method: "POST", body: { reason, version } }) });
  const close = () => { setOpen(false); setReason(""); raw.reset(); };
  return (
    <>
      <Button small onClick={() => setOpen(true)}><LockKeyhole size={14} aria-hidden />{t("evidence.raw")}</Button>
      {open && (
        <Dialog title={t("evidence.rawTitle")} onClose={close}>
          {raw.data ? (
            <><p className="mb-2 font-medium">{raw.data.subject}</p><pre className="max-h-[55vh] overflow-auto rounded-control bg-bg p-3 font-mono text-[13px] whitespace-pre-wrap">{raw.data.text}</pre>{raw.data.truncated && <p className="mt-2 text-dim">{t("evidence.rawTruncated")}</p>}</>
          ) : (
            <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); raw.mutate(); }}>
              <Notice tone="warn">{t("evidence.rawWarn")}</Notice>
              <label className="block"><span className="mb-1.5 block">{t("evidence.rawReason")}</span><textarea className="field h-20 py-2" required minLength={10} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
              {raw.isError && <ErrorState error={raw.error} />}
              <Button type="submit" variant="primary" busy={raw.isPending} disabled={reason.trim().length < 10}>{t("evidence.rawOpen")}<ChevronRight size={15} aria-hidden /></Button>
            </form>
          )}
        </Dialog>
      )}
    </>
  );
}
