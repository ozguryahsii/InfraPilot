"""Demo kurulum: kurum, kullanıcılar, sentetik kaynak ve geçmiş kararlar. Yalnız demo/test ortamında çalışır."""

import time
import uuid
from datetime import timedelta

from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from app.core import audit
from app.core.auth import ROLES, Principal
from app.core.config import Settings
from app.core.db import session_scope
from app.core.models import (
    AnalystReview,
    EvidenceRow,
    Incident,
    IngestionJob,
    KnowledgeItem,
    MaskPolicy,
    Membership,
    Organization,
    ProviderConfig,
    Role,
    Source,
    User,
    utcnow,
)
from app.demo.dataset import DEMO_POLICY, SENDER, Review, cases
from app.modules.soc import reviews
from app.worker import queue
from app.worker.main import drain

USERS = [
    ("analist@demo.invalid", "Demo Analist", "analyst", False),
    ("kidemli@demo.invalid", "Demo Kıdemli Analist", "analyst", True),
    ("yonetici@demo.invalid", "Demo Yönetici", "admin", False),
    ("izleyici@demo.invalid", "Demo İzleyici", "viewer", False),
]
# Raporlanan tablo sırası: yabancı anahtarlar nedeniyle TRUNCATE tek komutta yapılır.
_CASES = (
    "knowledge_items, analyst_reviews, analyst_notes, analyses, entity_tokens, evidence_rows, evidence_versions, "
    "ingestion_jobs, source_item_events, source_items, incidents"
)
_WIPE = f"audit_events, {_CASES}, sources, provider_configs, mask_policies, user_sessions, memberships, users, organizations"


def ensure_roles(db: Session) -> None:
    for name, perms in ROLES.items():
        role = db.get(Role, name)
        if role:
            role.permissions = perms
        else:
            db.add(Role(name=name, permissions=perms))
    db.flush()


def _guard(settings: Settings) -> None:
    if not settings.is_demo:
        raise SystemExit("Demo verisi üretim ortamına yüklenemez.")


def reset(settings: Settings, owner_session: Session) -> None:
    """Yalnız demo ortamında, içinde demo dışı kurum yoksa bütün verileri siler."""
    _guard(settings)
    if owner_session.scalar(select(Organization.id).where(~Organization.is_demo).limit(1)):
        raise SystemExit("Demo dışı kurum bulundu; sıfırlama durduruldu.")
    owner_session.execute(text(f"TRUNCATE {_WIPE} RESTART IDENTITY"))
    owner_session.execute(text("ALTER SEQUENCE incident_case_seq RESTART"))


def clear_cases(settings: Settings, owner_session: Session) -> None:
    """Vakaları ve onlardan üretilen her şeyi siler; ayarlar kalır. Örnek kaynak da gittiği için demo vakaları geri gelmez."""
    _guard(settings)
    owner_session.execute(text(f"TRUNCATE {_CASES} RESTART IDENTITY"))
    owner_session.execute(text("ALTER SEQUENCE incident_case_seq RESTART"))
    owner_session.execute(text("DELETE FROM sources WHERE kind = 'mock'"))
    for org_id in owner_session.scalars(select(Organization.id)):
        audit.record(owner_session, "cases.cleared", org_id=org_id)


def seed(settings: Settings) -> bool:
    """Boş veritabanını doldurur; veri varsa dokunmaz."""
    _guard(settings)
    with session_scope() as db:
        ensure_roles(db)
        if db.scalar(select(Organization.id).limit(1)):
            return False
        now = utcnow()
        org = Organization(id=uuid.uuid4(), slug="demo", name="Demo Kurum", is_demo=True)
        db.add(org)
        db.flush()
        people = {}
        for i, (email, name, role, raw) in enumerate(USERS):
            u = User(
                id=uuid.uuid4(),
                email=email,
                display_name=name,
                is_demo=True,
                created_at=now + timedelta(milliseconds=i),
            )
            db.add(u)
            db.flush()
            db.add(Membership(organization_id=org.id, user_id=u.id, role=role, raw_access=raw))
            people[role] = people.get(role) or u
        db.add(MaskPolicy(organization_id=org.id, version=1, settings=DEMO_POLICY, is_active=True))
        db.add(ProviderConfig(organization_id=org.id, provider="mock", model="mock-deterministic-1", is_active=True))
        src = Source(
            id=uuid.uuid4(),
            organization_id=org.id,
            kind="mock",
            name="Sentetik SOC kaynağı",
            provider="Örnek SOC (kurgusal)",
            health="connected",
            poll_seconds=180,
            next_poll_at=now + timedelta(seconds=180),
            config={"anchor": now.isoformat(), "batches": ["history"], "sender_allowlist": [SENDER]},
        )
        db.add(src)
        db.add(
            Source(
                organization_id=org.id,
                kind="graph",
                name="Kurumsal OneDrive",
                provider=settings.graph_provider_name,
                health="not_configured",
                enabled=True,
                poll_seconds=settings.default_poll_seconds,
            )
        )
        org_id, src_id, analyst = org.id, src.id, people["analyst"]
        principal = Principal(
            analyst.id,
            analyst.display_name,
            org.id,
            org.name,
            "analyst",
            frozenset(ROLES["analyst"]),
            uuid.uuid4(),
            "",
            True,
        )
        audit.record(db, "demo.seeded", org_id=org.id)
        queue.enqueue(db, org_id=org_id, kind="sync", dedupe_key=f"sync:{src_id}", source_id=src_id)
    _settle(settings)
    _apply_reviews(settings, principal, now, "history")
    with session_scope() as db:
        s = db.get_one(Source, src_id)
        s.config = {**s.config, "batches": ["history", "recent"]}
        queue.enqueue(db, org_id=org_id, kind="sync", dedupe_key=f"sync:{src_id}", source_id=src_id)
    _settle(settings)
    _apply_reviews(settings, principal, now, "recent")
    with session_scope() as db:
        s = db.get_one(Source, src_id)
        s.config = {**s.config, "release_on_sync": True}
        # Demo başlangıcında yalnız son iki vaka "yeni" görünsün.
        newest = select(Incident.id).order_by(Incident.received_at.desc()).limit(2)
        db.execute(update(Incident).where(Incident.id.not_in(newest)).values(unseen_update=False))
    return True


def _settle(settings: Settings) -> None:
    """Kuyruk boşalana kadar çalışır; açık olan worker'ın aldığı işlerin bitmesini de bekler."""
    for _ in range(300):
        drain(settings)
        with session_scope() as db:
            if not db.scalar(select(IngestionJob.id).where(IngestionJob.state.in_(("queued", "running"))).limit(1)):
                return
        time.sleep(0.1)


def _apply_reviews(settings: Settings, p: Principal, anchor, batch: str) -> None:  # noqa: ANN001
    for c in cases(anchor):
        if c.batch != batch or not c.review:
            continue
        with session_scope() as db:
            inc = db.scalars(select(Incident).where(Incident.group_key == c.sid)).one()
            refs = list(
                db.scalars(
                    select(EvidenceRow.ref)
                    .where(EvidenceRow.incident_id == inc.id)
                    .order_by(EvidenceRow.ordinal)
                    .limit(2)
                )
            )
            chain: list[Review] = [r for r in (c.review.correction_of, c.review) if r]
            for r in chain:
                when = min(inc.received_at + timedelta(hours=r.hours if r is chain[0] else r.hours + 20), utcnow())
                rev = reviews.save_review(
                    db,
                    p,
                    inc,
                    settings,
                    verdict=r.verdict,
                    rationale=r.rationale,
                    evidence_refs=refs,
                    verification_steps=r.steps,
                )
                db.flush()
                # Demo geçmişi gerçekçi görünsün diye sentetik kararlar geriye tarihlenir.
                db.get_one(AnalystReview, rev.id).created_at = when
                if r is chain[0]:
                    inc.first_reviewed_at = when
                inc.updated_at = when
            k = db.scalars(
                select(KnowledgeItem).where(KnowledgeItem.incident_id == inc.id, KnowledgeItem.status == "suggested")
            ).one()
            k.created_at = when
            if c.review.approve:
                reviews.decide_knowledge(db, p, k, settings, "approve", None)
                k.decided_at = when
            if c.review.resolve:
                reviews.set_workflow(db, p, inc, "resolved")
