"""Onaylı vaka hafızasından benzer kayıt bulma. Yalnız aktif, insan onaylı kayıtlar aday olur."""

import uuid
from typing import Any

from sqlalchemy import Text, cast, func, select
from sqlalchemy.orm import Session

from app.core.models import EntityToken, Incident, KnowledgeItem

TOP_K = 3
MIN_SCORE = 3.0
_ENTITY = {
    "user": "kullanıcı",
    "host": "sunucu",
    "internal_ip": "iç IP",
    "customer": "müşteri",
    "ad_domain": "AD alanı",
}


def find_similar(db: Session, inc: Incident, limit: int = TOP_K) -> list[dict[str, Any]]:
    k = KnowledgeItem
    words = " ".join(filter(None, (inc.title, inc.rule_name, inc.process_name)))
    # Kelimeler OR ile aranır; kullanıcı girdisi tsquery sözdizimi olarak yorumlanmaz.
    q = func.replace(cast(func.plainto_tsquery("turkish", words), Text), "&", "|")
    rank = func.ts_rank(k.search_vector, func.to_tsquery("turkish", func.nullif(q, "")))
    rows = db.execute(
        select(k, func.coalesce(rank, 0.0), Incident)
        .join(Incident, Incident.id == k.incident_id)
        .where(k.organization_id == inc.organization_id, k.status == "approved", k.incident_id != inc.id)
    ).all()
    if not rows:
        return []
    mine = {  # noqa: C416 - dict(Result) satırları değil anahtarları okur
        h: cls
        for h, cls in db.execute(
            select(EntityToken.value_hmac, EntityToken.entity_class).where(
                EntityToken.incident_id == inc.id, EntityToken.entity_class.in_(_ENTITY)
            )
        )
    }
    shared: dict[uuid.UUID, set[str]] = {}
    if mine:
        for iid, h in db.execute(
            select(EntityToken.incident_id, EntityToken.value_hmac).where(
                EntityToken.organization_id == inc.organization_id,
                EntityToken.value_hmac.in_(mine),
                EntityToken.incident_id != inc.id,
            )
        ):
            shared.setdefault(iid, set()).add(h)
    out = []
    for item, r, other in rows:
        score, why, diff = float(r) * 2, [], []
        for a, b, w, name in (
            (inc.rule_name, item.rule_name, 4, "kural"),
            (inc.process_name, item.process_name, 2, "proses"),
            (inc.source_system, item.source_system, 0.5, "kaynak sistem"),
        ):
            if a and b and a.lower() == b.lower():
                score += w
                why.append(f"Aynı {name}: {b}")
            elif a and b:
                diff.append(f"{name.capitalize()} farklı: {b}")
        if inc.event_type == item.event_type and inc.event_type != "other":
            score += 2
            why.append("Aynı olay türü")
        overlap = sorted({_ENTITY[mine[h]] for h in shared.get(item.incident_id, ())})
        if overlap:
            score += 1.5 * len(overlap)
            why.append("Ortak varlık: " + ", ".join(overlap))
        else:
            diff.append("Ortak kullanıcı, sunucu ya da iç IP yok")
        if inc.source_severity != other.source_severity:
            diff.append(f"Kaynak önem derecesi farklı: {other.source_severity}")
        days = abs((inc.received_at - other.received_at).days)
        diff.append(f"Aralarında {days} gün var")
        if score >= MIN_SCORE:
            out.append(
                {
                    "case_id": other.case_no,
                    "incident_id": str(other.id),
                    "knowledge_id": str(item.id),
                    "title": item.title,
                    "verdict": item.verdict,
                    "lesson": item.body,
                    "received_at": other.received_at.isoformat(),
                    "reasons": why,
                    "differences": diff,
                    "score": round(score, 2),
                }
            )
    return sorted(out, key=lambda x: (-x["score"], x["case_id"]))[:limit]
