import { Link } from "react-router-dom";
import type { Schemas } from "../lib/api";
import { dateTime } from "../lib/format";
import { useCode, useI18n } from "../lib/i18n";
import { Empty, Td, Th } from "./ui";

const show = (v: unknown): string => (Array.isArray(v) ? v.map(show).join(", ") : v !== null && typeof v === "object" ? JSON.stringify(v) : String(v));
export function AuditTable({ rows, caseColumn }: { rows: Schemas["AuditOut"][]; caseColumn?: boolean }) {
  const { t, lang } = useI18n();
  const code = useCode();
  if (!rows.length) return <Empty title={t("audit.empty")} />;
  return (
    <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={t("tab.audit")}>
      <table className="w-full min-w-[700px]"><thead><tr className="border-b border-line"><Th className="pl-4">{t("audit.at")}</Th><Th>{t("audit.actor")}</Th><Th>{t("audit.action")}</Th>{caseColumn && <Th>{t("audit.object")}</Th>}<Th>{t("audit.detail")}</Th></tr></thead>
        <tbody>{rows.map((r) => (
          <tr key={r.id} className="border-b border-line last:border-0"><Td className="pl-4 whitespace-nowrap text-dim">{dateTime(r.at, lang)}</Td><Td className="whitespace-nowrap">{r.actor}</Td><Td>{code("action", r.action)}</Td>
            {caseColumn && <Td className="whitespace-nowrap">{r.object_type === "incident" ? <Link className="text-accent hover:underline" to={`/soc/incidents/${r.object_id}`}>{String(r.detail.case_no ?? r.object_id)}</Link> : <span className="text-dim">{r.object_type ?? "–"}</span>}</Td>}
            <Td className="text-[13px] text-dim [overflow-wrap:anywhere]">{Object.entries(r.detail).filter(([k, v]) => k !== "case_no" && v !== null && show(v) !== "").map(([k, v]) => `${k}: ${show(v)}`).join("; ") || "–"}</Td></tr>))}</tbody></table>
    </div>
  );
}
