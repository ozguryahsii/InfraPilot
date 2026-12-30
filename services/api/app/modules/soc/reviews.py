"""Analist kararı ve onaylı hafıza. Karar değişince eski sürüm silinmez, etkinliği kaldırılır."""

import uuid

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core import audit
from app.core.auth import Principal
from app.core.config import Settings
from app.core.errors import ProcessingError
from app.core.models import (
    AnalystNote,
    AnalystReview,
    EvidenceRow,
    Incident,
    KnowledgeItem,
    SourceItem,
    utcnow,
)
from app.modules.soc.ingest import load_masker, persist_tokens, set_state


def _mask(db: Session, inc: Incident, settings: Settings, *texts: str | None) -> list[str | None]:
    """Analist metni de hafızaya ve modele gidebilir; kaydetmeden önce aynı maskeden geçer."""
    m = load_masker(db, inc.organization_id, inc.id, settings)
    out = [m.text(t.strip()) if t and t.strip() else None for t in texts]
    persist_tokens(db, m, inc.organization_id, inc.id)
    return out


def save_review(
    db: Session,
    p: Principal,
    inc: Incident,
    settings: Settings,
    *,
    verdict: str,
    rationale: str,
    evidence_refs: list[str],
    verification_steps: str | None,
) -> AnalystReview:
    refs = list(dict.fromkeys(evidence_refs))
    found = set(db.scalars(select(EvidenceRow.ref).where(EvidenceRow.incident_id == inc.id, EvidenceRow.ref.in_(refs))))
    if missing := [r for r in refs if r not in found]:
        raise ProcessingError("EVIDENCE_UNKNOWN", f"Kanıt bulunamadı: {', '.join(missing[:5])}")
    why, steps = _mask(db, inc, settings, rationale, verification_steps)
    last = db.scalar(select(func.max(AnalystReview.version)).where(AnalystReview.incident_id == inc.id)) or 0
    db.execute(
        update(AnalystReview)
        .where(AnalystReview.incident_id == inc.id, AnalystReview.is_active)
        .values(is_active=False)
    )
    # Karar düzeltildiyse ona dayanan bilgi kaydı da artık geçerli değildir.
    db.execute(
        update(KnowledgeItem)
        .where(KnowledgeItem.incident_id == inc.id, KnowledgeItem.status.in_(("suggested", "approved")))
        .values(status="superseded")
    )
    r = AnalystReview(
        id=uuid.uuid4(),
        organization_id=inc.organization_id,
        incident_id=inc.id,
        version=last + 1,
        verdict=verdict,
        rationale=why or "",
        verification_steps=steps,
        evidence_refs=refs,
        evidence_version=inc.evidence_version,
        ai_assessment_at_review=inc.ai_assessment,
        analyst_id=p.user_id,
    )
    db.add(r)
    db.flush()
    db.add(
        KnowledgeItem(
            organization_id=inc.organization_id,
            incident_id=inc.id,
            review_id=r.id,
            title=inc.title,
            body="\n".join(filter(None, (why, f"Doğrulama: {steps}" if steps else None))),
            verdict=verdict,
            rule_name=inc.rule_name,
            event_type=inc.event_type,
            process_name=inc.process_name,
            source_system=inc.source_system,
        )
    )
    inc.current_verdict, inc.verdict_stale, inc.unseen_update = verdict, False, False
    inc.first_reviewed_at = inc.first_reviewed_at or utcnow()
    if inc.workflow_status == "open":
        inc.workflow_status = "reviewing"
    for item in db.scalars(
        select(SourceItem).where(SourceItem.incident_id == inc.id, SourceItem.state == "review_required")
    ):
        set_state(db, item, "reviewed")
    audit.record(
        db,
        "review.saved",
        org_id=inc.organization_id,
        actor=p.name,
        actor_id=p.user_id,
        object_type="incident",
        object_id=inc.id,
        case_no=inc.case_no,
        verdict=verdict,
        version=r.version,
        evidence=refs[:20],
    )
    return r


def set_workflow(db: Session, p: Principal, inc: Incident, status: str) -> None:
    if status == inc.workflow_status:
        return
    if status == "resolved":
        if not inc.current_verdict:
            raise ProcessingError("VERDICT_REQUIRED", "İncelemeyi tamamlamak için önce karar kaydedin")
        if inc.verdict_stale:
            raise ProcessingError("VERDICT_STALE", "Karardan sonra yeni kanıt geldi; kararı güncelleyin")
    old, inc.workflow_status = inc.workflow_status, status
    audit.record(
        db,
        "incident.workflow",
        org_id=inc.organization_id,
        actor=p.name,
        actor_id=p.user_id,
        object_type="incident",
        object_id=inc.id,
        case_no=inc.case_no,
        from_status=old,
        to_status=status,
    )


def add_note(db: Session, p: Principal, inc: Incident, settings: Settings, body: str) -> AnalystNote:
    (masked,) = _mask(db, inc, settings, body)
    n = AnalystNote(
        id=uuid.uuid4(),
        organization_id=inc.organization_id,
        incident_id=inc.id,
        author_id=p.user_id,
        body=masked or "",
        created_at=utcnow(),
    )
    db.add(n)
    audit.record(
        db,
        "note.added",
        org_id=inc.organization_id,
        actor=p.name,
        actor_id=p.user_id,
        object_type="incident",
        object_id=inc.id,
        case_no=inc.case_no,
    )
    return n


def decide_knowledge(
    db: Session, p: Principal, k: KnowledgeItem, settings: Settings, action: str, body: str | None
) -> None:
    allowed = {
        "approve": ("suggested", "revoked"),
        "revoke": ("suggested", "approved"),
        "edit": ("suggested", "revoked"),
    }
    if k.status not in allowed[action]:
        raise ProcessingError("KNOWLEDGE_STATE", "Bu kayıt için işlem uygulanamaz")
    inc = db.get_one(Incident, k.incident_id)
    if action == "edit":
        (masked,) = _mask(db, inc, settings, body)
        if not masked:
            raise ProcessingError("KNOWLEDGE_EMPTY", "Bilgi notu boş olamaz")
        k.body = masked
    else:
        if action == "approve":
            active = db.scalar(select(AnalystReview.id).where(AnalystReview.id == k.review_id, AnalystReview.is_active))
            if not active:
                raise ProcessingError("REVIEW_INACTIVE", "Dayandığı karar artık etkin değil")
        k.status = "approved" if action == "approve" else "revoked"
        k.decided_by, k.decided_at = p.user_id, utcnow()
    audit.record(
        db,
        f"knowledge.{action}",
        org_id=k.organization_id,
        actor=p.name,
        actor_id=p.user_id,
        object_type="incident",
        object_id=inc.id,
        case_no=inc.case_no,
        knowledge=str(k.id),
    )
