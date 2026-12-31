import csv
import io
from datetime import datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import ColumnElement, Text, case, cast, exists, func, or_, select
from sqlalchemy.orm import Session, aliased

from app.core import audit, copilot_auth, onedrive_auth
from app.core.auth import Principal, require
from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.models import (
    SEVERITIES,
    Analysis,
    AnalystNote,
    AnalystReview,
    AuditEvent,
    EvidenceRow,
    EvidenceVersion,
    Incident,
    IngestionJob,
    KnowledgeItem,
    Source,
    SourceItem,
    User,
    utcnow,
)
from app.integrations.graph.connection import effective
from app.modules.soc import metrics as metrics_mod
from app.modules.soc import reviews, schemas
from app.modules.soc.analysis import preview
from app.modules.soc.ingest import build_source, enqueue_analysis
from app.modules.soc.parser import parse_eml
from app.modules.soc.retrieval import find_similar
from app.worker import queue

router = APIRouter(prefix="/api/v1/soc", tags=["soc"])
Read = Depends(require("incident:read"))


def _incident(db: Session, p: Principal, iid: UUID, lock: bool = False) -> Incident:
    q = select(Incident).where(Incident.id == iid, Incident.organization_id == p.org_id)
    inc = db.scalar(q.with_for_update() if lock else q)
    if not inc:
        raise HTTPException(404, "Vaka bulunamadı")
    return inc


def _source(db: Session, p: Principal, sid: UUID) -> Source:
    src = db.scalar(select(Source).where(Source.id == sid, Source.organization_id == p.org_id))
    if not src:
        raise HTTPException(404, "Kaynak bulunamadı")
    return src


def like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_") + "%"


class Filters:
    def __init__(
        self,
        q: str = Query("", max_length=200),
        severity: list[str] = Query([]),
        status: list[schemas.Workflow] = Query([]),
        ai: list[str] = Query([]),
        verdict: list[str] = Query([]),
        source: UUID | None = None,
        attention: Literal["review", "update", "gaps"] | None = None,
        date_from: datetime | None = Query(None, alias="from"),
        date_to: datetime | None = Query(None, alias="to"),
    ) -> None:
        self.q, self.severity, self.status, self.ai, self.verdict = q.strip(), severity, status, ai, verdict
        self.source, self.attention, self.date_from, self.date_to = source, attention, date_from, date_to

    def conditions(self, p: Principal) -> list[ColumnElement[bool]]:
        i, c = Incident, [Incident.organization_id == p.org_id]
        if self.q:
            c.append(
                or_(
                    *(
                        col.ilike(like(self.q))
                        for col in (
                            i.title,
                            i.rule_name,
                            i.case_no,
                            i.provider_incident_id,
                            i.process_name,
                            i.source_system,
                        )
                    )
                )
            )
        if self.severity:
            c.append(i.source_severity.in_(self.severity))
        if self.status:
            c.append(i.workflow_status.in_(self.status))
        if self.ai:
            c.append(or_(i.ai_assessment.in_(self.ai), (i.ai_assessment.is_(None)) & ("none" in self.ai)))
        if self.verdict:
            c.append(
                or_(i.current_verdict.in_(self.verdict), (i.current_verdict.is_(None)) & ("pending" in self.verdict))
            )
        if self.source:
            c.append(i.source_id == self.source)
        if self.attention == "review":
            c.append((i.workflow_status != "resolved") & (i.current_verdict.is_(None) | i.verdict_stale))
        elif self.attention == "update":
            c.append(i.unseen_update)
        elif self.attention == "gaps":
            c.append(i.has_gaps)
        if self.date_from:
            c.append(i.received_at >= self.date_from)
        if self.date_to:
            c.append(i.received_at < self.date_to)
        return c


_SEV_ORDER = case({s: n for n, s in enumerate(reversed(SEVERITIES))}, value=Incident.source_severity)
_SORT: dict[str, Any] = {
    "received_at": Incident.received_at,
    "updated_at": Incident.updated_at,
    "severity": _SEV_ORDER,
    "case_no": Incident.case_no,
    "title": Incident.title,
}


@router.get("/incidents")
def list_incidents(
    f: Filters = Depends(),
    page: int = Query(1, ge=1, le=10_000),
    page_size: int = Query(20, ge=1, le=100),
    sort: Literal["received_at", "updated_at", "severity", "case_no", "title"] = "updated_at",
    order: Literal["asc", "desc"] = "desc",
    p: Principal = Read,
    db: Session = Depends(get_db, scope="function"),
) -> schemas.IncidentPage:
    cond = f.conditions(p)
    total = db.scalar(select(func.count()).select_from(Incident).where(*cond)) or 0
    col = _SORT[sort]
    rows = db.scalars(
        select(Incident)
        .where(*cond)
        .order_by(col.asc() if order == "asc" else col.desc(), Incident.id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    return schemas.IncidentPage(
        items=[schemas.IncidentRow.model_validate(r) for r in rows], total=total, page=page, page_size=page_size
    )


def csv_safe(v: Any) -> str:
    """Elektronik tablo formül enjeksiyonunu engeller."""
    s = "" if v is None else str(v)
    return "'" + s if s.lstrip()[:1] in ("=", "+", "-", "@") or s[:1] in ("\t", "\r", "\n") else s


@router.get("/incidents/export", response_class=Response)
def export_incidents(
    f: Filters = Depends(),
    p: Principal = Depends(require("incident:export")),
    db: Session = Depends(get_db, scope="function"),
) -> Response:
    rows = db.scalars(select(Incident).where(*f.conditions(p)).order_by(Incident.received_at.desc()).limit(5000)).all()
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";", quoting=csv.QUOTE_ALL)
    cols = (
        "case_no",
        "provider_incident_id",
        "title",
        "source_severity",
        "workflow_status",
        "ai_assessment",
        "current_verdict",
        "received_at",
        "updated_at",
    )
    w.writerow(cols)
    for r in rows:
        w.writerow([csv_safe(v.isoformat() if isinstance(v := getattr(r, c), datetime) else v) for c in cols])
    audit.record(db, "incident.export", org_id=p.org_id, actor=p.name, actor_id=p.user_id, rows=len(rows))
    return Response(
        "\ufeff" + buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="vakalar.csv"', "Cache-Control": "no-store"},
    )


@router.get("/incidents/{iid}")
def get_incident(
    iid: UUID, p: Principal = Read, db: Session = Depends(get_db, scope="function")
) -> schemas.IncidentDetail:
    inc = _incident(db, p, iid)
    S = schemas
    analyses = [
        S.AnalysisOut.model_validate(a)
        for a in db.scalars(
            select(Analysis).where(Analysis.incident_id == iid).order_by(Analysis.sequence.desc()).limit(50)
        )
    ]
    revs = db.execute(
        select(AnalystReview, User.display_name)
        .join(User, User.id == AnalystReview.analyst_id)
        .where(AnalystReview.incident_id == iid)
        .order_by(AnalystReview.version.desc())
    ).all()
    notes = db.execute(
        select(AnalystNote, User.display_name)
        .join(User, User.id == AnalystNote.author_id)
        .where(AnalystNote.incident_id == iid)
        .order_by(AnalystNote.created_at.desc())
    ).all()
    return S.IncidentDetail(
        **S.IncidentRow.model_validate(inc).model_dump(),
        process_name=inc.process_name,
        source_system=inc.source_system,
        source_name=db.get_one(Source, inc.source_id).name,
        event_at=inc.event_at,
        first_reviewed_at=inc.first_reviewed_at,
        versions=[
            S.EvidenceVersionOut.model_validate(v)
            for v in db.scalars(
                select(EvidenceVersion)
                .where(EvidenceVersion.incident_id == iid)
                .order_by(EvidenceVersion.version.desc())
            )
        ],
        latest_analysis=analyses[0] if analyses else None,
        analyses=analyses,
        reviews=[
            S.ReviewOut(**{c.name: getattr(r, c.name) for c in AnalystReview.__table__.columns}, analyst=a)
            for r, a in revs
        ],
        notes=[S.NoteOut(id=n.id, body=n.body, author=a, created_at=n.created_at) for n, a in notes],
        items=[
            S.SourceItemOut.model_validate(i)
            for i in db.scalars(select(SourceItem).where(SourceItem.incident_id == iid).order_by(SourceItem.created_at))
        ],
    )


@router.get("/incidents/{iid}/evidence")
def get_evidence(
    iid: UUID, version: int | None = None, p: Principal = Read, db: Session = Depends(get_db, scope="function")
) -> list[schemas.EvidenceOut]:
    _incident(db, p, iid)
    q = select(EvidenceRow, EvidenceVersion.version).join(EvidenceVersion).where(EvidenceRow.incident_id == iid)
    if version:
        q = q.where(EvidenceVersion.version == version)
    return [
        schemas.EvidenceOut(
            id=r.id,
            ref=r.ref,
            kind=r.kind,
            label=r.label,
            source_ref=r.source_ref,
            data=r.data,
            row_hash=r.row_hash,
            evidence_version=v,
        )
        for r, v in db.execute(q.order_by(EvidenceRow.ordinal))
    ]


@router.get("/incidents/{iid}/similar")
def get_similar(
    iid: UUID, p: Principal = Read, db: Session = Depends(get_db, scope="function")
) -> list[schemas.SimilarCase]:
    return [schemas.SimilarCase(**s) for s in find_similar(db, _incident(db, p, iid), 5)]


@router.post("/incidents/{iid}/seen", status_code=204)
def mark_seen(
    iid: UUID, p: Principal = Depends(require("note:write")), db: Session = Depends(get_db, scope="function")
) -> None:
    _incident(db, p, iid, lock=True).unseen_update = False


@router.post("/incidents/{iid}/reviews", status_code=201)
def create_review(
    iid: UUID,
    body: schemas.ReviewIn,
    p: Principal = Depends(require("review:write")),
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
) -> schemas.ReviewOut:
    r = reviews.save_review(db, p, _incident(db, p, iid, lock=True), s, **body.model_dump())
    return schemas.ReviewOut(**{c.name: getattr(r, c.name) for c in AnalystReview.__table__.columns}, analyst=p.name)


@router.post("/incidents/{iid}/workflow")
def change_workflow(
    iid: UUID,
    body: schemas.WorkflowIn,
    p: Principal = Depends(require("review:write")),
    db: Session = Depends(get_db, scope="function"),
) -> schemas.IncidentRow:
    inc = _incident(db, p, iid, lock=True)
    reviews.set_workflow(db, p, inc, body.status)
    return schemas.IncidentRow.model_validate(inc)


@router.post("/incidents/{iid}/notes", status_code=201)
def create_note(
    iid: UUID,
    body: schemas.NoteIn,
    p: Principal = Depends(require("note:write")),
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
) -> schemas.NoteOut:
    n = reviews.add_note(db, p, _incident(db, p, iid, lock=True), s, body.body)
    return schemas.NoteOut(id=n.id, body=n.body, author=p.name, created_at=n.created_at)


@router.post("/incidents/{iid}/analyses", status_code=202)
def reprocess(
    iid: UUID,
    p: Principal = Depends(require("incident:reprocess")),
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
) -> schemas.JobRef:
    own = copilot_auth.active(db, p.org_id)
    if own and not copilot_auth.ready(p):
        raise HTTPException(409, "Önce Copilot için Microsoft hesabınızla oturum açın")
    inc = _incident(db, p, iid, lock=True)
    job = enqueue_analysis(db, inc, s, requested_by=p.user_id)
    if job:
        audit.record(
            db,
            "analysis.requested",
            org_id=p.org_id,
            actor=p.name,
            actor_id=p.user_id,
            object_type="incident",
            object_id=inc.id,
            case_no=inc.case_no,
        )
    if own:
        db.commit()  # iş görünür olmadan çalıştırıcı başlamasın
        copilot_auth.kick(p, s)
    return schemas.JobRef(job_id=job, queued=job is not None)


@router.get("/incidents/{iid}/egress-preview")
def egress_preview(
    iid: UUID,
    p: Principal = Depends(require("egress:preview")),
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
) -> schemas.EgressPreview:
    from app.modules.soc.ingest import active_policy

    payload, omitted = preview(db, _incident(db, p, iid), s)
    # Kapı engellediyse maskelenmemiş kalıntı içerebilecek yük gösterilmez.
    return schemas.EgressPreview(
        payload={} if payload.reasons else payload.body,
        blocked_reasons=payload.reasons,
        policy_version=active_policy(db, p.org_id).version,
        omitted=omitted,
        characters=len(payload.serialized),
    )


@router.post("/incidents/{iid}/raw")
def view_raw(
    iid: UUID,
    body: schemas.RawIn,
    response: Response,
    p: Principal = Depends(require("raw:read")),
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
) -> schemas.RawOut:
    """Ham içeriği kaynaktan anlık okur; saklamaz. Görüntüleme gerekçesiyle denetime yazılır."""
    inc = _incident(db, p, iid)
    q = (
        select(EvidenceVersion, SourceItem)
        .join(SourceItem, SourceItem.id == EvidenceVersion.source_item_id)
        .where(EvidenceVersion.incident_id == iid)
    )
    row = db.execute(
        q.where(EvidenceVersion.version == body.version) if body.version else q.order_by(EvidenceVersion.version.desc())
    ).first()
    if not row:
        raise HTTPException(404, "Kanıt sürümü bulunamadı")
    ver, item = row
    audit.record(
        db,
        "raw.view",
        org_id=p.org_id,
        actor=p.name,
        actor_id=p.user_id,
        object_type="incident",
        object_id=inc.id,
        case_no=inc.case_no,
        version=ver.version,
        reason=reviews._mask(db, inc, s, body.reason)[0],
    )
    db.commit()  # okuma başarısız olsa da erişim denemesi kayıtlı kalır
    with onedrive_auth.use(onedrive_auth.SIGNIN.key_for(p)):
        data = build_source(db.get_one(Source, item.source_id), s).read(item.item_id, s.max_eml_bytes)
    mail = parse_eml(data, s)
    text = "\n".join([*(f"{k}: {v}" for k, v in mail.fields.items()), "", mail.description])
    response.headers["Cache-Control"] = "no-store"
    return schemas.RawOut(version=ver.version, subject=mail.subject, text=text[:100_000], truncated=len(text) > 100_000)


@router.get("/incidents/{iid}/audit")
def incident_audit(
    iid: UUID, p: Principal = Depends(require("incident:audit")), db: Session = Depends(get_db, scope="function")
) -> list[schemas.AuditOut]:
    _incident(db, p, iid)
    return [
        schemas.AuditOut.model_validate(a)
        for a in db.scalars(
            select(AuditEvent)
            .where(
                AuditEvent.organization_id == p.org_id,
                AuditEvent.object_type == "incident",
                AuditEvent.object_id == str(iid),
            )
            .order_by(AuditEvent.at.desc())
            .limit(200)
        )
    ]


@router.get("/metrics")
def get_metrics(
    date_from: datetime | None = Query(None, alias="from"),
    date_to: datetime | None = Query(None, alias="to"),
    p: Principal = Read,
    db: Session = Depends(get_db, scope="function"),
) -> schemas.Metrics:
    end = date_to or utcnow()
    start = date_from or end - timedelta(days=7)
    if start.tzinfo is None or end.tzinfo is None or not timedelta(0) < end - start <= timedelta(days=400):
        raise HTTPException(422, "Geçersiz tarih aralığı")
    return schemas.Metrics(**metrics_mod.compute(db, p.org_id, start, end))


def hide(v: str) -> str:
    return "" if not v else v[:4] + "…" + v[-3:] if len(v) > 10 else "•••"


def source_out(src: Source, s: Settings, p: Principal) -> schemas.SourceOut:
    ids: dict[str, str] = {}
    conn = locked = None
    if src.kind == "graph":
        locked = "server" if s.graph_enabled else None if s.own_pseudonym_key else "pseudonym_key"
        if not locked and p.can("source:manage") and (c := src.config.get("connection")):
            conn = schemas.GraphConnection(
                **c,
                senders=src.config.get("sender_allowlist", []),
                auto_sync=src.config.get("auto_sync", False),
                auto_analyze=src.config.get("auto_analyze", False),
            )
        s = effective(src, s)
    if src.kind == "graph":
        ids = {"tenant": hide(s.graph_tenant_id), "drive": hide(s.graph_drive_id), "folder": hide(s.graph_folder_id)}
    return schemas.SourceOut(
        **{
            c: getattr(src, c)
            for c in (
                "id",
                "kind",
                "name",
                "provider",
                "enabled",
                "poll_seconds",
                "health",
                "health_detail",
                "last_sync_at",
                "last_success_at",
                "next_poll_at",
                "last_test",
            )
        },
        identifiers=ids,
        pending_demo_items=bool(src.kind == "mock" and src.config.get("release_on_sync")),
        own_signin=src.kind == "graph" and s.graph_delegated,
        auto_sync=bool(src.config.get("auto_sync")),
        auto_analyze=src.config.get("auto_analyze") is not False,
        connection=conn,
        connection_locked=locked,
    )


@router.get("/sources")
def list_sources(
    p: Principal = Read, db: Session = Depends(get_db, scope="function"), s: Settings = Depends(get_settings)
) -> list[schemas.SourceOut]:
    return [
        source_out(x, s, p)
        for x in db.scalars(
            select(Source).where(Source.organization_id == p.org_id).order_by(Source.kind.desc(), Source.name)
        )
    ]


@router.patch("/sources/{sid}")
def update_source(
    sid: UUID,
    body: schemas.SourceIn,
    p: Principal = Depends(require("source:manage")),
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
) -> schemas.SourceOut:
    src = _source(db, p, sid)
    changes = body.model_dump(exclude_none=True)
    for k, v in changes.items():
        setattr(src, k, v)
    audit.record(
        db,
        "source.updated",
        org_id=p.org_id,
        actor=p.name,
        actor_id=p.user_id,
        object_type="source",
        object_id=src.id,
        **changes,
    )
    return source_out(src, s, p)


@router.put("/sources/{sid}/connection")
def set_connection(
    sid: UUID,
    body: schemas.GraphConnection,
    p: Principal = Depends(require("source:manage")),
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
) -> schemas.SourceOut:
    """OneDrive kimliklerini kaydeder. Sır kabul edilmez; okuma yine kullanıcının Microsoft oturumunu ister."""
    src = _source(db, p, sid)
    if src.kind != "graph":
        raise HTTPException(409, "Bu kaynak OneDrive bağlantısı değil")
    if s.graph_enabled:
        raise HTTPException(409, "OneDrive bağlantısı sunucu ayarından yönetiliyor")
    if not s.own_pseudonym_key:
        raise HTTPException(409, "Önce sunucuda kendi PSEUDONYM_KEY değerinizi tanımlayın")
    new = body.model_dump(exclude={"senders", "auto_analyze", "auto_sync"})
    if body.auto_sync != src.config.get("auto_sync", False):
        onedrive_auth.SIGNIN.forget_all()  # düzenli eşitleme ayrı bir Microsoft onayı ister
    if body.auto_analyze != src.config.get("auto_analyze", False):
        copilot_auth.SIGNIN.forget_all()
    changed = sorted(k for k, v in new.items() if v != (src.config.get("connection") or {}).get(k))
    src.config = {
        **src.config,
        "connection": new,
        "sender_allowlist": [x.lower() for x in body.senders],
        "auto_sync": body.auto_sync,
        "auto_analyze": body.auto_analyze,
    }
    if changed:
        src.health, src.health_detail, src.last_test = "permission_required", "Microsoft oturumu bekleniyor", None
        onedrive_auth.SIGNIN.forget_all()  # eski uygulama ya da klasör için alınmış oturumlar
    audit.record(
        db,
        "source.updated",
        org_id=p.org_id,
        actor=p.name,
        actor_id=p.user_id,
        object_type="source",
        object_id=src.id,
        changed=changed,
        auto_sync=body.auto_sync,
        auto_analyze=body.auto_analyze,
        senders=len(body.senders),
    )
    return source_out(src, s, p)


@router.post("/sources/{sid}/test")
def test_source(
    sid: UUID,
    p: Principal = Depends(require("source:manage")),
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
) -> schemas.SourceOut:
    from app.core.errors import ProcessingError

    src = _source(db, p, sid)
    try:
        with onedrive_auth.use(onedrive_auth.SIGNIN.key_for(p)):
            r = build_source(src, s).test()
        health, detail, checks = r.health, r.detail, r.checks
    except ProcessingError as e:
        health, detail, checks = "not_configured" if e.code == "GRAPH_NOT_CONFIGURED" else "error", e.message, []
    src.health, src.health_detail = health, detail
    src.last_test = {"at": utcnow().isoformat(), "health": health, "detail": detail, "checks": checks}
    audit.record(
        db,
        "source.tested",
        org_id=p.org_id,
        actor=p.name,
        actor_id=p.user_id,
        object_type="source",
        object_id=src.id,
        health=health,
        checks=checks,
    )
    return source_out(src, s, p)


@router.post("/sources/{sid}/sync", status_code=202)
def sync(
    sid: UUID,
    p: Principal = Depends(require("job:retry")),
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
) -> schemas.JobRef:
    src = _source(db, p, sid)
    if not src.enabled:
        raise HTTPException(409, "Kaynak devre dışı")
    eff = effective(src, s)
    if src.kind == "graph" and not eff.graph_enabled:
        raise HTTPException(409, "OneDrive bağlantısı henüz yapılandırılmadı")
    delegated = src.kind == "graph" and eff.graph_delegated
    if delegated and not onedrive_auth.SIGNIN.current(onedrive_auth.SIGNIN.key_for(p)):
        raise HTTPException(409, "Önce OneDrive için Microsoft hesabınızla oturum açın")
    job = queue.enqueue(
        db,
        org_id=p.org_id,
        kind="sync",
        dedupe_key=f"sync:{src.id}",
        source_id=src.id,
        requested_by=p.user_id,
        max_attempts=1 if delegated else s.job_max_attempts,
    )
    audit.record(
        db,
        "source.sync_requested",
        org_id=p.org_id,
        actor=p.name,
        actor_id=p.user_id,
        object_type="source",
        object_id=src.id,
    )
    if delegated:
        db.commit()  # iş görünür olmadan çalıştırıcı başlamasın
        onedrive_auth.run_sync(src.id, onedrive_auth.SIGNIN.key_for(p), s)
    return schemas.JobRef(job_id=job, queued=job is not None)


@router.get("/jobs")
def list_jobs(
    state: list[str] = Query([]),
    kind: list[str] = Query([]),
    problem: bool = False,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    p: Principal = Depends(require("job:read")),
    db: Session = Depends(get_db, scope="function"),
) -> schemas.JobPage:
    j = IngestionJob
    cond = [j.organization_id == p.org_id]
    if state:
        cond.append(j.state.in_(state))
    if kind:
        cond.append(j.kind.in_(kind))
    if problem:
        # Yinelenen ileti beklenen davranıştır; sorun listesinde gösterilmez.
        newer = aliased(IngestionJob)
        # Yeniden denenen işin eski kaydı artık sorun değildir; yalnız son deneme gösterilir.
        cond.append(
            ~exists().where(
                newer.organization_id == p.org_id,
                newer.dedupe_key == j.dedupe_key,
                newer.kind == j.kind,
                newer.created_at > j.created_at,
            )
        )
        cond.append(
            or_(
                j.state.in_(("failed", "retry_wait")),
                (j.kind == "ingest")
                & SourceItem.state.in_(("rejected", "quarantined", "failed"))
                & SourceItem.error_code.not_in(("DUPLICATE_CONTENT", "DUPLICATE_MESSAGE")),
            )
        )
    base = (
        select(j, SourceItem, Incident)
        .outerjoin(SourceItem, SourceItem.id == j.source_item_id)
        .outerjoin(Incident, Incident.id == func.coalesce(j.incident_id, SourceItem.incident_id))
        .where(*cond)
    )
    total = db.scalar(select(func.count()).select_from(base.with_only_columns(j.id).subquery())) or 0
    items = []
    for job, item, inc in db.execute(
        base.order_by(j.created_at.desc(), j.id).offset((page - 1) * page_size).limit(page_size)
    ):
        o = schemas.JobOut.model_validate(job)
        o.new_items = (job.payload or {}).get("new_items")
        if item:
            o.item_name, o.item_remote_id, o.item_state, o.item_error = (
                item.name,
                hide(item.item_id),
                item.state,
                item.error_code,
            )
        if inc:
            o.incident_id, o.case_no = inc.id, inc.case_no
        items.append(o)
    return schemas.JobPage(items=items, total=total, page=page, page_size=page_size)


@router.post("/jobs/{jid}/retry", status_code=202)
def retry_job(
    jid: UUID,
    p: Principal = Depends(require("job:retry")),
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
) -> schemas.JobRef:
    job = db.scalar(select(IngestionJob).where(IngestionJob.id == jid, IngestionJob.organization_id == p.org_id))
    if not job:
        raise HTTPException(404, "İş bulunamadı")
    item = db.get(SourceItem, job.source_item_id) if job.source_item_id else None
    retryable = job.state == "failed" or (
        item and item.state in ("rejected", "quarantined", "failed") and not item.incident_id
    )
    if not retryable:
        raise HTTPException(409, "Yalnız başarısız veya durdurulmuş işler yeniden denenebilir")
    own = job.kind == "analyze" and copilot_auth.active(db, p.org_id)
    if own and not copilot_auth.ready(p):
        raise HTTPException(409, "Önce Copilot için Microsoft hesabınızla oturum açın")
    new = queue.enqueue(
        db,
        org_id=p.org_id,
        kind=job.kind,
        dedupe_key=job.dedupe_key,
        source_id=job.source_id,
        source_item_id=job.source_item_id,
        incident_id=job.incident_id,
        requested_by=p.user_id,
        max_attempts=s.job_max_attempts,
    )
    audit.record(
        db,
        "job.retry_requested",
        org_id=p.org_id,
        actor=p.name,
        actor_id=p.user_id,
        object_type="job",
        object_id=job.id,
        kind=job.kind,
    )
    if own:
        db.commit()
        copilot_auth.kick(p, s)
    return schemas.JobRef(job_id=new, queued=new is not None)


# --- Öğrenme merkezi ---
@router.get("/knowledge")
def list_knowledge(
    status: Literal["approved", "suggested", "revoked", "superseded"] = "approved",
    q: str = Query("", max_length=200),
    verdict: list[str] = Query([]),
    event_type: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    p: Principal = Depends(require("knowledge:read")),
    db: Session = Depends(get_db, scope="function"),
) -> schemas.KnowledgePage:
    k = KnowledgeItem
    org = k.organization_id == p.org_id
    cond = [org, k.status == status]
    if q.strip():
        cond.append(
            or_(
                k.search_vector.op("@@")(func.websearch_to_tsquery("turkish", q)),
                k.title.ilike(like(q.strip())),
                k.body.ilike(like(q.strip())),
                Incident.case_no.ilike(like(q.strip())),
            )
        )
    if verdict:
        cond.append(k.verdict.in_(verdict))
    if event_type:
        cond.append(k.event_type == event_type)
    versions = select(func.count()).where(AnalystReview.incident_id == k.incident_id).correlate(k).scalar_subquery()
    used = (
        select(func.count(func.distinct(Analysis.incident_id)))
        .where(
            Analysis.organization_id == p.org_id,
            Analysis.retrieved_cases.contains(
                func.jsonb_build_array(func.jsonb_build_object("knowledge_id", cast(k.id, Text)))
            ),
        )
        .correlate(k)
        .scalar_subquery()
    )
    decider = User.__table__.alias("decider")
    base = (
        select(k, Incident.case_no, AnalystReview.version, versions, User.display_name, decider.c.display_name, used)
        .join(Incident, Incident.id == k.incident_id)
        .join(AnalystReview, AnalystReview.id == k.review_id)
        .join(User, User.id == AnalystReview.analyst_id)
        .outerjoin(decider, decider.c.id == k.decided_by)
        .where(*cond)
    )
    total = db.scalar(select(func.count()).select_from(base.with_only_columns(k.id).subquery())) or 0
    rows = db.execute(base.order_by(k.updated_at.desc(), k.id).offset((page - 1) * page_size).limit(page_size))
    counts = dict(db.execute(select(k.status, func.count()).where(org).group_by(k.status)).all())
    return schemas.KnowledgePage(
        items=[
            schemas.KnowledgeOut(
                id=i.id,
                incident_id=i.incident_id,
                case_no=cn,
                status=i.status,
                title=i.title,
                body=i.body,
                verdict=i.verdict,
                rule_name=i.rule_name,
                event_type=i.event_type,
                process_name=i.process_name,
                review_version=rv,
                review_versions=vc,
                analyst=an,
                decided_by=dn,
                decided_at=i.decided_at,
                created_at=i.created_at,
                used_in=u,
            )
            for i, cn, rv, vc, an, dn, u in rows
        ],
        total=total,
        page=page,
        page_size=page_size,
        approved=counts.get("approved", 0),
        suggested=counts.get("suggested", 0),
        last_feedback_at=db.scalar(
            select(func.max(AnalystReview.created_at)).where(AnalystReview.organization_id == p.org_id)
        ),
    )


@router.post("/knowledge/{kid}", status_code=204)
def decide(
    kid: UUID,
    body: schemas.KnowledgeIn,
    p: Principal = Depends(require("knowledge:decide")),
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
) -> None:
    k = db.scalar(
        select(KnowledgeItem)
        .where(KnowledgeItem.id == kid, KnowledgeItem.organization_id == p.org_id)
        .with_for_update()
    )
    if not k:
        raise HTTPException(404, "Kayıt bulunamadı")
    reviews.decide_knowledge(db, p, k, s, body.action, body.body)
