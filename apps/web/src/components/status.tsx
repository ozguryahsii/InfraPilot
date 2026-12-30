import { ArrowUp, ChevronsUp, CircleDashed, CircleHelp, Equal, type LucideIcon, Minus, Scale, ShieldAlert, ShieldCheck, ShieldQuestion, ShieldX } from "lucide-react";
import { useCode, useI18n } from "../lib/i18n";
import { cx } from "./ui";

export const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNKNOWN"] as const;
export const sevColor = (s: string) => `var(--sev-${s.toLowerCase()})`;
const SEV_ICON: Record<string, LucideIcon> = { CRITICAL: ChevronsUp, HIGH: ArrowUp, MEDIUM: Equal, LOW: Minus, INFORMATIONAL: CircleDashed, UNKNOWN: CircleHelp };

export function Severity({ value }: { value: string }) {
  const code = useCode();
  const Icon = SEV_ICON[value] ?? CircleHelp;
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <span className="grid size-5 place-items-center rounded-[5px] text-[#0b1220]" style={{ background: sevColor(value) }}><Icon size={14} strokeWidth={2.6} aria-hidden /></span>
      {code("sev", value)}
    </span>
  );
}

const AI_ICON: Record<string, LucideIcon> = { likely_malicious: ShieldX, suspicious: ShieldAlert, likely_benign: ShieldCheck, needs_review: ShieldQuestion };
export function Assessment({ value, status }: { value: string | null; status: string }) {
  const code = useCode();
  const Icon = value ? AI_ICON[value] ?? ShieldQuestion : CircleDashed;
  return <span className={cx("inline-flex items-center gap-1.5 whitespace-nowrap", !value && "text-dim")}><Icon size={16} className="shrink-0 text-dim" aria-hidden />{value ? code("ai", value) : code("aiStatus", status)}</span>;
}

export function Verdict({ value, stale }: { value: string | null; stale?: boolean }) {
  const code = useCode();
  const { t } = useI18n();
  return (
    <span className={cx("inline-flex items-center gap-1.5 whitespace-nowrap", !value && "text-dim")}>
      {value && <Scale size={15} className="shrink-0 text-dim" aria-hidden />}
      {value ? code("verdict", value) : t("verdict.pending")}
      {stale && <span className="rounded border border-warn/60 px-1.5 text-[12px]">{t("incident.stale")}</span>}
    </span>
  );
}
export function Workflow({ value }: { value: string }) {
  const code = useCode();
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap">
      <span aria-hidden className={cx("size-2 rounded-full", value === "resolved" ? "bg-ok" : value === "reviewing" ? "bg-accent" : "border-2 border-dim")} />
      {code("workflow", value)}
    </span>
  );
}
