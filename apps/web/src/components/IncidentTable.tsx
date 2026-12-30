import { Bell, FileQuestion } from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import type { MouseEvent } from "react";
import type { Incident } from "../lib/api";
import { dateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { Assessment, sevColor, Severity, Verdict, Workflow } from "./status";
import { Td, Th } from "./ui";

export const isNew = (r: Incident) => r.workflow_status === "open" && !r.current_verdict && r.evidence_version === 1 && r.unseen_update;

function Flags({ r }: { r: Incident }) {
  const { t } = useI18n();
  return (
    <>
      {r.unseen_update && <span className="inline-flex items-center gap-1 rounded bg-accent-soft px-1.5 text-[12px] font-medium"><Bell size={11} aria-hidden />{t(isNew(r) ? "incident.new" : "incident.updated")}</span>}
      {r.has_gaps && <span className="inline-flex items-center gap-1 text-[12px] text-dim"><FileQuestion size={12} aria-hidden />{t("incident.gap")}</span>}
    </>
  );
}

/** Dar ekranda kart, geniş ekranda yatay kaydırılabilen tablo. */
export function IncidentTable({ rows, compact }: { rows: Incident[]; compact?: boolean }) {
  const { t, lang } = useI18n();
  const nav = useNavigate();
  // Klavye ve ekran okuyucu başlıktaki bağlantıyı kullanır; satır tıklaması fare için kolaylıktır.
  const open = (e: MouseEvent, id: string) => { if (!(e.target as Element).closest("a") && !getSelection()?.toString()) nav(`/soc/incidents/${id}`); };
  return (
    <>
      <ul className="divide-y divide-line md:hidden">
        {rows.map((r) => (
          <li key={r.id} className="border-l-4 p-3.5" style={{ borderLeftColor: sevColor(r.source_severity) }}>
            <div className="mb-1.5 flex flex-wrap items-center gap-2 text-dim"><span>{r.case_no}</span><Flags r={r} /></div>
            <Link to={`/soc/incidents/${r.id}`} className="font-medium text-ink hover:underline">{r.title}</Link>
            <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1.5"><Severity value={r.source_severity} /><Assessment value={r.ai_assessment} status={r.ai_status} /><Verdict value={r.current_verdict} stale={r.verdict_stale} /><Workflow value={r.workflow_status} /></div>
            <p className="mt-1.5 text-dim">{dateTime(r.received_at, lang)}</p>
          </li>
        ))}
      </ul>
      <div className="hidden overflow-x-auto md:block" tabIndex={0} role="region" aria-label={t("incidents.title")}>
        <table className={compact ? "w-full min-w-[680px]" : "w-full min-w-[1000px]"}>
          <thead><tr className="border-b border-line"><Th className="pl-4">{t("col.severityShort")}</Th>{!compact && <Th>{t("col.case")}</Th>}<Th className="w-[34%]">{t("col.title")}</Th><Th>{t("col.ai")}</Th><Th>{t("col.verdict")}</Th>{!compact && <Th>{t("col.workflow")}</Th>}<Th>{t(compact ? "col.received" : "col.source")}</Th>{!compact && <><Th>{t("col.updated")}</Th><Th>{t("col.action")}</Th></>}</tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id} onClick={(e) => open(e, r.id)} className="cursor-pointer border-b border-line last:border-0 hover:bg-raised/60">
                <td className="border-l-4 px-3 py-2.5 align-top" style={{ borderLeftColor: sevColor(r.source_severity) }}><Severity value={r.source_severity} /></td>
                {!compact && <Td className="whitespace-nowrap">{r.case_no}</Td>}
                <Td><Link to={`/soc/incidents/${r.id}`} className="font-medium text-ink hover:underline">{r.title}</Link>
                  <div className="mt-0.5 flex flex-wrap items-center gap-x-2.5 text-[13px] text-dim">{compact && r.case_no}{r.provider_incident_id && <span className="whitespace-nowrap">{r.provider_incident_id}</span>}<Flags r={r} /></div></Td>
                <Td className="[&_span]:whitespace-normal"><Assessment value={r.ai_assessment} status={r.ai_status} /></Td>
                <Td className="[&_span]:whitespace-normal"><Verdict value={r.current_verdict} stale={r.verdict_stale} /></Td>
                {!compact && <Td><Workflow value={r.workflow_status} /></Td>}
                {compact ? <Td className="whitespace-nowrap text-dim">{dateTime(r.received_at, lang)}</Td> : <Td className="text-dim">{r.provider}</Td>}
                {!compact && <><Td className="whitespace-nowrap text-dim">{dateTime(r.updated_at, lang)}</Td><Td><Link to={`/soc/incidents/${r.id}`} aria-label={`${t("incident.open")}: ${r.case_no}`} className="text-accent hover:underline">{t("incident.open")}</Link></Td></>}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
