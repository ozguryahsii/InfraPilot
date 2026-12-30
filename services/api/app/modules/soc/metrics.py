"""Pano ölçümleri. Tanımlar arayüzdeki açıklamalarla aynıdır."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Date, cast, func, select
from sqlalchemy.orm import Session

from app.core.models import Incident, KnowledgeItem, SourceItem

TZ = "Europe/Istanbul"


def compute(db: Session, org: uuid.UUID, start: datetime, end: datetime) -> dict[str, Any]:
    inc = Incident
    scope = (inc.organization_id == org, inc.received_at >= start, inc.received_at < end)

    def n(*cond: Any) -> int:
        return db.scalar(select(func.count()).select_from(inc).where(*scope, *cond)) or 0

    total = n()
    analyzed = n(inc.ai_status == "completed")
    avg = db.scalar(
        select(func.avg(func.extract("epoch", inc.first_reviewed_at - inc.received_at))).where(
            *scope, inc.first_reviewed_at.is_not(None)
        )
    )
    day = cast(func.timezone(TZ, inc.received_at), Date)
    daily: dict[str, dict[str, int]] = {}
    for d, sev, c in db.execute(
        select(day, inc.source_severity, func.count()).where(*scope).group_by(day, inc.source_severity)
    ):
        daily.setdefault(d.isoformat(), {})[sev] = c
    verdicts = {
        v or "pending": c
        for v, c in db.execute(select(inc.current_verdict, func.count()).where(*scope).group_by(inc.current_verdict))
    }
    items = {  # noqa: C416 - dict(Result) satırları değil anahtarları okur
        s: c
        for s, c in db.execute(
            select(SourceItem.state, func.count()).where(SourceItem.organization_id == org).group_by(SourceItem.state)
        )
    }
    parsed = sum(items.get(s, 0) for s in ("parsed", "masked", "queued", "analyzed", "review_required", "reviewed"))
    unparsed = (
        db.scalar(
            select(func.count())
            .select_from(SourceItem)
            .where(
                SourceItem.organization_id == org,
                SourceItem.state.in_(("rejected", "quarantined", "failed")),
                SourceItem.error_code.not_in(("DUPLICATE_CONTENT", "DUPLICATE_MESSAGE")),
            )
        )
        or 0
    )
    corrected = n(inc.current_verdict == "true_positive", inc.ai_assessment == "likely_benign") + n(
        inc.current_verdict.in_(("false_positive", "benign_true_positive")),
        inc.ai_assessment.in_(("likely_malicious", "suspicious")),
    )
    return {
        "total": total,
        "open_critical_high": n(inc.workflow_status != "resolved", inc.source_severity.in_(("CRITICAL", "HIGH"))),
        "awaiting_review": n(inc.workflow_status != "resolved", inc.current_verdict.is_(None) | inc.verdict_stale),
        "analyzed": analyzed,
        "analyzed_pct": round(100 * analyzed / total, 1) if total else None,
        "avg_review_seconds": float(avg) if avg is not None else None,
        "reviewed": n(inc.first_reviewed_at.is_not(None)),
        "daily": [{"date": d, "counts": c} for d, c in sorted(daily.items())],
        "verdicts": verdicts,
        "evidence_gap": n(inc.has_gaps),
        "ai_disagreement": corrected,
        "unprocessed_files": unparsed,
        "parser_success_pct": round(100 * parsed / (parsed + unparsed), 1) if parsed + unparsed else None,
        "approved_knowledge": db.scalar(
            select(func.count())
            .select_from(KnowledgeItem)
            .where(KnowledgeItem.organization_id == org, KnowledgeItem.status == "approved")
        )
        or 0,
    }
