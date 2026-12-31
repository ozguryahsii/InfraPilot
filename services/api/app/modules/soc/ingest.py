"""Alım boru hattı: discovered → fetching → parsed → masked → queued."""

import hashlib
import hmac
import json
import uuid
from datetime import timedelta
from email.utils import parseaddr
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core import audit
from app.core.config import Settings
from app.core.errors import ProcessingError, QuarantinedError
from app.core.models import (
    EntityToken,
    EvidenceRow,
    EvidenceVersion,
    Incident,
    KnowledgeItem,
    MaskPolicy,
    ProviderConfig,
    Source,
    SourceItem,
    SourceItemEvent,
    case_seq,
    utcnow,
)
from app.integrations.base import CloudSource
from app.modules.soc.parser import ParsedMail, parse_eml
from app.security.masking import Masker
from app.worker import queue


def build_source(src: Source, settings: Settings) -> CloudSource:
    if src.kind == "mock":
        from app.integrations.mock import MockSource

        if not settings.is_demo:
            raise ProcessingError("MOCK_DISABLED", "Sentetik kaynak üretimde kapalıdır")
        return MockSource(src.config)
    from app.integrations.graph.client import GraphSource
    from app.integrations.graph.connection import effective

    settings = effective(src, settings)
    if not settings.graph_enabled:
        raise ProcessingError("GRAPH_NOT_CONFIGURED", "Graph bağlantısı yapılandırılmadı")
    return GraphSource(settings)


def set_state(db: Session, item: SourceItem, state: str, code: str | None = None) -> None:
    if item.state == state and item.error_code == code:
        return
    db.add(
        SourceItemEvent(
            organization_id=item.organization_id,
            source_item_id=item.id,
            from_state=item.state,
            to_state=state,
            code=code,
        )
    )
    item.state, item.error_code, item.updated_at = state, code, utcnow()


def sync_source(db: Session, src: Source, settings: Settings) -> int:
    """Yalnız seçili klasörü listeler ve yeni (öğe, eTag) çiftlerini kuyruğa alır."""
    if src.kind == "mock" and src.config.get("release_on_sync"):
        # Demo: ilk elle senkronda bekletilen sentetik iletiler görünür olur.
        src.config = {**src.config, "batches": ["history", "recent", "live"], "release_on_sync": False}
    client = build_source(src, settings)
    known = set(db.execute(select(SourceItem.item_id, SourceItem.etag).where(SourceItem.source_id == src.id)))
    new = 0
    for r in client.list_items():
        if (r.item_id, r.etag) in known:
            continue
        item = SourceItem(
            id=uuid.uuid4(),
            organization_id=src.organization_id,
            source_id=src.id,
            item_id=r.item_id,
            etag=r.etag,
            name=r.name,
            size=r.size,
            state="discovered",
        )
        db.add(item)
        db.flush()
        db.add(
            SourceItemEvent(
                organization_id=src.organization_id, source_item_id=item.id, from_state=None, to_state="discovered"
            )
        )
        queue.enqueue(
            db,
            org_id=src.organization_id,
            kind="ingest",
            dedupe_key=f"ingest:{item.id}",
            source_id=src.id,
            source_item_id=item.id,
            max_attempts=settings.job_max_attempts,
        )
        new += 1
    now = utcnow()
    src.last_sync_at = src.last_success_at = now
    src.next_poll_at = now + timedelta(seconds=src.poll_seconds)
    src.health, src.health_detail = "connected", None
    return new


def active_policy(db: Session, org_id: uuid.UUID) -> MaskPolicy:
    p = db.scalar(select(MaskPolicy).where(MaskPolicy.organization_id == org_id, MaskPolicy.is_active))
    if not p:
        raise ProcessingError("MASK_POLICY_MISSING", "Aktif maskeleme politikası yok; işlem durduruldu")
    return p


def load_masker(db: Session, org_id: uuid.UUID, incident_id: uuid.UUID | None, settings: Settings) -> Masker:
    p = active_policy(db, org_id)
    known = {}
    if incident_id:
        known = {
            (t.entity_class, t.value_hmac): t.token
            for t in db.scalars(select(EntityToken).where(EntityToken.incident_id == incident_id))
        }
    return Masker(settings.pseudonym_key, str(org_id), p.settings, p.version, known)


def persist_tokens(db: Session, m: Masker, org_id: uuid.UUID, incident_id: uuid.UUID) -> None:
    db.add_all(
        EntityToken(organization_id=org_id, incident_id=incident_id, entity_class=c, value_hmac=h, token=t)
        for (c, h), t in m.created.items()
    )
    m.created.clear()


def _hash(settings: Settings, value: str) -> str:
    return hmac.new(settings.pseudonym_key.encode(), value.encode(), hashlib.sha256).hexdigest()


def ingest_item(db: Session, item_id: uuid.UUID, settings: Settings) -> None:
    item = db.get_one(SourceItem, item_id, with_for_update=True)
    if (
        item.state not in ("discovered", "retry_wait", "fetching", "failed", "quarantined", "rejected")
        or item.incident_id
    ):
        return  # iş tekrarlandı ama öğe zaten işlenmiş
    src = db.get_one(Source, item.source_id)
    set_state(db, item, "fetching")
    db.commit()

    data = build_source(src, settings).read(item.item_id, settings.max_eml_bytes)
    org = item.organization_id
    digest = hashlib.sha256(data).hexdigest()
    # Aynı kurumda eşzamanlı alım sıraya girer: tekilleştirme ve vaka gruplama yarışsız olur.
    db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"), {"k": f"ingest:{org}"})
    db.refresh(item, with_for_update=True)
    item.content_hash, item.size = digest, len(data)
    if dup := db.scalar(
        select(SourceItem)
        .where(
            SourceItem.organization_id == org,
            SourceItem.content_hash == digest,
            SourceItem.id != item.id,
            SourceItem.incident_id.is_not(None),
        )
        .limit(1)
    ):
        item.incident_id = dup.incident_id
        set_state(db, item, "rejected", "DUPLICATE_CONTENT")
        return

    mail = parse_eml(data, settings)
    del data
    allow = {a.lower() for a in src.config.get("sender_allowlist", [])}
    if src.kind == "graph":
        allow |= {a.strip().lower() for a in settings.graph_sender_allowlist.split(",") if a.strip()}
    sender = parseaddr(mail.sender)[1].lower()
    if not allow or not (sender in allow or "@" + sender.rpartition("@")[2] in allow):
        raise QuarantinedError("SENDER_NOT_ALLOWED", "Gönderici izinli listede değil")
    set_state(db, item, "parsed")

    item.body_hash = mail.body_hash
    if mail.message_id:
        item.message_id_hash = _hash(settings, mail.message_id)
        same = db.scalars(
            select(SourceItem).where(
                SourceItem.organization_id == org,
                SourceItem.message_id_hash == item.message_id_hash,
                SourceItem.id != item.id,
                SourceItem.incident_id.is_not(None),
            )
        ).all()
        if match := next((s for s in same if s.body_hash == mail.body_hash), None):
            item.incident_id = match.incident_id
            set_state(db, item, "rejected", "DUPLICATE_MESSAGE")
            return
        if same:
            # Aynı Message-ID farklı içerikle geldi: bildirimi düşürmek yerine işler ve işaretleriz.
            mail.warn("MESSAGE_ID_REUSED")
    _store(db, item, src, mail, digest, settings)


def _store(db: Session, item: SourceItem, src: Source, mail: ParsedMail, digest: str, settings: Settings) -> None:
    org, now = item.organization_id, utcnow()
    pid = mail.fields.get("incident_id")
    group = pid.upper() if pid else f"mail:{mail.body_hash[:32]}"
    inc = db.scalar(
        select(Incident)
        .where(Incident.organization_id == org, Incident.provider == src.provider, Incident.group_key == group)
        .with_for_update()
    )
    is_update = inc is not None
    received = min(mail.received_at or mail.sent_at or item.created_at, now)
    m = load_masker(db, org, inc.id if inc else None, settings)
    m.learn(
        users=[v for k in ("user", "target_user") if (v := mail.fields.get(k))],
        hosts=[v for k in ("host",) if (v := mail.fields.get(k))],
    )
    for c in mail.csvs:
        for _, r in c.samples:
            m.learn(
                users=[r[k] for k in ("user", "target_user") if r.get(k)],
                hosts=[r[k] for k in ("host", "src_host", "dst_host") if r.get(k)],
            )

    # Bir yerde kullanıcı diye geçen ad, öteki metinlerde de maskelensin diye önce hepsi taranır.
    m.discover(
        mail.subject,
        mail.description,
        *mail.fields.values(),
        *(t for _, t in mail.text_attachments),
        *(v for c in mail.csvs for _, r in c.samples for v in r.values()),
    )
    title = m.text(mail.fields.get("rule") or mail.subject or "Başlıksız bildirim")[:300]
    if inc is None:
        inc = Incident(
            id=uuid.uuid4(),
            organization_id=org,
            case_no=f"VK-{db.scalar(case_seq.next_value()):05d}",
            provider=src.provider,
            group_key=group,
            provider_incident_id=pid,
            source_id=src.id,
            title=title,
            received_at=received,
            source_severity=mail.severity,
            event_type=mail.event_type,
            workflow_status="open",
            evidence_version=0,
            evidence_counter=0,
        )
        db.add(inc)
        db.flush()
    inc.evidence_version += 1
    inc.updated_at = max(received, inc.updated_at or received) if is_update else received
    inc.unseen_update = True  # yeni ya da güncellenmiş vaka, bir analist açana kadar vurgulanır
    if is_update:
        if mail.severity != "UNKNOWN":
            inc.source_severity = mail.severity
        if inc.workflow_status == "resolved":
            inc.workflow_status = "open"  # yeni kanıt geldi; kapalı vaka yeniden açılır
        if inc.current_verdict:
            inc.verdict_stale = True
    inc.rule_name = inc.rule_name or (m.text(mail.fields["rule"])[:300] if mail.fields.get("rule") else None)
    inc.process_name = inc.process_name or (
        m.field("process", mail.fields["process"])[:200] if mail.fields.get("process") else None
    )
    inc.source_system = inc.source_system or (
        m.text(mail.fields["source_system"])[:200] if mail.fields.get("source_system") else None
    )
    inc.event_at = inc.event_at or mail.event_at
    if inc.event_type == "other":
        inc.event_type = mail.event_type
    warnings = [{**w, **({"attachment": m.text(w["attachment"])} if "attachment" in w else {})} for w in mail.warnings]
    gap_codes = {
        "FIELDS_MISSING",
        "SEVERITY_MISSING",
        "INCIDENT_ID_MISSING",
        "ATTACHMENT_QUARANTINED",
        "CSV_ROW_LIMIT",
        "PARSE_TIME_LIMIT",
        "BODY_EMPTY",
        "BODY_TRUNCATED",
        "BYTES_UNPARSEABLE",
        "CSV_HEADER_UNRECOGNIZED",
    }
    inc.has_gaps = any(w["code"] in gap_codes for w in warnings)

    ver = EvidenceVersion(
        id=uuid.uuid4(),
        organization_id=org,
        incident_id=inc.id,
        source_item_id=item.id,
        version=inc.evidence_version,
        subject=m.text(mail.subject),
        description=m.text(mail.description) or None,
        content_hash=digest,
        sent_at=mail.sent_at,
        received_at=received,
        warnings=warnings,
        attachments=[{**a, "name": m.text(a["name"])} for a in mail.attachments],
        mask_policy_version=m.policy_version,
    )
    db.add(ver)
    db.flush()

    def add(kind: str, label: str, source_ref: str, data: dict[str, Any]) -> None:
        inc.evidence_counter += 1
        db.add(
            EvidenceRow(
                organization_id=org,
                incident_id=inc.id,
                evidence_version_id=ver.id,
                ref=f"E-{inc.evidence_counter:03d}",
                ordinal=inc.evidence_counter,
                kind=kind,
                label=label,
                source_ref=source_ref,
                data=data,
                row_hash=hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False).encode()).hexdigest(),
            )
        )

    fields = {k: m.field(_field_key(k), v) for k, v in mail.fields.items() if k != "incident_id"}
    if fields:
        add("fields", "Bildirim alanları", "eml:body", fields)
    if ver.description:
        add("text", "SOC açıklaması", "eml:body", {"text": ver.description[:8000]})
    for name, t in mail.text_attachments:
        add("text", m.text(name), f"attachment:{m.text(name)}", {"text": m.text(t)[:8000]})
    for c in mail.csvs:
        name = m.text(c.name)
        add(
            "csv_aggregate",
            name,
            f"attachment:{name}",
            {
                "row_count": c.row_count,
                "duplicate_rows": c.duplicate_rows,
                "truncated": c.truncated,
                "first_time": c.first_time.isoformat() if c.first_time else None,
                "last_time": c.last_time.isoformat() if c.last_time else None,
                "totals": c.totals,
                "distinct": c.distinct,
                "top": {k: [[m.field(k, v), n] for v, n in vals] for k, vals in c.top.items()},
                "top_flows": [{k: m.field(k, v) for k, v in f.items()} for f in c.top_flows],
                "masked_columns": len(c.unmapped),
            },
        )
        for lineno, r in c.samples:
            # Tanınmayan kolonların adı da veri sayılır; yalnız sıra numarası gösterilir.
            unk = [k for k in r if k.startswith("col:")]
            row = {(f"kolon_{unk.index(k) + 1}" if k in unk else k): m.field(k, v) for k, v in r.items() if v}
            add("csv_row", name, f"attachment:{name}#L{lineno}", row)
    ver.redaction_counts = dict(m.counts)
    persist_tokens(db, m, org, inc.id)
    item.incident_id = inc.id
    set_state(db, item, "masked")
    if not auto_analyze(db, src):
        # AI'ya kendiliğinden hiçbir şey gitmez; analist "Yorumla"ya basar.
        inc.ai_status, inc.ai_assessment = "manual", None
        set_state(db, item, "review_required")
    else:
        enqueue_analysis(db, inc, settings, item=item)
        set_state(db, item, "queued")
    audit.record(
        db,
        "incident.updated" if is_update else "incident.created",
        org_id=org,
        object_type="incident",
        object_id=inc.id,
        case_no=inc.case_no,
        evidence_version=inc.evidence_version,
        severity=inc.source_severity,
        warnings=sorted({w["code"] for w in warnings}),
    )


def _field_key(k: str) -> str:
    return {
        "severity": "severity",
        "event_at": "timestamp",
        "source_system": "product",
        "rule_category": "category",
    }.get(k, k)


def auto_analyze(db: Session, src: Source) -> bool:
    """Kaynağın seçimi geçerlidir. Seçim yoksa Copilot dışında kendiliğinden yorumlanır."""
    if (choice := src.config.get("auto_analyze")) is not None:
        return bool(choice)
    return not db.scalar(
        select(ProviderConfig.id).where(
            ProviderConfig.organization_id == src.organization_id,
            ProviderConfig.is_active,
            ProviderConfig.provider == "copilot",
        )
    )


def enqueue_analysis(
    db: Session,
    inc: Incident,
    settings: Settings,
    *,
    item: SourceItem | None = None,
    requested_by: uuid.UUID | None = None,
) -> uuid.UUID | None:
    job = queue.enqueue(
        db,
        org_id=inc.organization_id,
        kind="analyze",
        dedupe_key=f"analyze:{inc.id}:{inc.evidence_version}",
        incident_id=inc.id,
        source_item_id=item.id if item else None,
        requested_by=requested_by,
        max_attempts=settings.job_max_attempts,
    )
    if job:
        inc.ai_status = "queued"
    return job


def knowledge_count(db: Session, org_id: uuid.UUID) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(KnowledgeItem)
            .where(KnowledgeItem.organization_id == org_id, KnowledgeItem.status == "approved")
        )
        or 0
    )
