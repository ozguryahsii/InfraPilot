"""Alan modeli. Kiracıya ait her tablo organization_id taşır; ham e-posta/ek içeriği saklanmaz."""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    Computed,
    DateTime,
    ForeignKey,
    Index,
    Sequence,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, TSVECTOR, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNKNOWN")
ITEM_STATES = (
    "discovered",
    "fetching",
    "parsed",
    "masked",
    "queued",
    "analyzed",
    "review_required",
    "reviewed",
    "retry_wait",
    "rejected",
    "quarantined",
    "failed",
)
VERDICTS = ("true_positive", "benign_true_positive", "false_positive", "inconclusive")
WORKFLOW = ("open", "reviewing", "resolved")


def _in(col: str, values: tuple[str, ...]) -> str:
    return f"{col} IN ({', '.join(repr(v) for v in values)})"


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    type_annotation_map = {
        dict[str, Any]: JSONB,
        list[Any]: JSONB,
        datetime: DateTime(timezone=True),
        uuid.UUID: UUID(as_uuid=True),
        str: Text,
    }


class IdMixin:
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    created_at: Mapped[datetime] = mapped_column(default=utcnow, server_default=text("now()"))


class OrgMixin(IdMixin):
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"), index=True)


class Organization(IdMixin, Base):
    __tablename__ = "organizations"
    slug: Mapped[str] = mapped_column(unique=True)
    name: Mapped[str]
    is_demo: Mapped[bool] = mapped_column(default=False)


class User(IdMixin, Base):
    __tablename__ = "users"
    email: Mapped[str] = mapped_column(unique=True)
    display_name: Mapped[str]
    external_subject: Mapped[str | None] = mapped_column(unique=True)
    is_active: Mapped[bool] = mapped_column(default=True)
    is_demo: Mapped[bool] = mapped_column(default=False)


class Role(Base):
    __tablename__ = "roles"
    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    permissions: Mapped[list[Any]]


class Membership(OrgMixin, Base):
    __tablename__ = "memberships"
    __table_args__ = (UniqueConstraint("organization_id", "user_id"),)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), index=True)
    role: Mapped[str] = mapped_column(ForeignKey("roles.name"))
    raw_access: Mapped[bool] = mapped_column(default=False)


class UserSession(IdMixin, Base):
    __tablename__ = "user_sessions"
    token_hash: Mapped[str] = mapped_column(unique=True)
    csrf_token: Mapped[str]
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    membership_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("memberships.id"))
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]


class Source(OrgMixin, Base):
    __tablename__ = "sources"
    __table_args__ = (UniqueConstraint("organization_id", "name"), CheckConstraint(_in("kind", ("mock", "graph"))))
    kind: Mapped[str]
    name: Mapped[str]
    provider: Mapped[str]
    config: Mapped[dict[str, Any]] = mapped_column(default=dict)
    enabled: Mapped[bool] = mapped_column(default=True)
    poll_seconds: Mapped[int] = mapped_column(default=180)
    health: Mapped[str] = mapped_column(default="not_configured")
    health_detail: Mapped[str | None]
    last_sync_at: Mapped[datetime | None]
    last_success_at: Mapped[datetime | None]
    next_poll_at: Mapped[datetime | None]
    last_test: Mapped[dict[str, Any] | None]


class SourceItem(OrgMixin, Base):
    __tablename__ = "source_items"
    __table_args__ = (
        UniqueConstraint("source_id", "item_id", "etag"),
        CheckConstraint(_in("state", ITEM_STATES)),
        Index("ix_source_items_org_hash", "organization_id", "content_hash"),
        Index("ix_source_items_org_msgid", "organization_id", "message_id_hash"),
        Index("ix_source_items_org_state", "organization_id", "state"),
    )
    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sources.id"))
    item_id: Mapped[str]
    etag: Mapped[str]
    name: Mapped[str]
    size: Mapped[int | None]
    content_hash: Mapped[str | None]
    message_id_hash: Mapped[str | None]
    body_hash: Mapped[str | None]
    state: Mapped[str] = mapped_column(default="discovered")
    error_code: Mapped[str | None]
    incident_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("incidents.id"), index=True)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


class SourceItemEvent(OrgMixin, Base):
    __tablename__ = "source_item_events"
    source_item_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("source_items.id"), index=True)
    from_state: Mapped[str | None]
    to_state: Mapped[str]
    code: Mapped[str | None]


class IngestionJob(OrgMixin, Base):
    __tablename__ = "ingestion_jobs"
    __table_args__ = (
        CheckConstraint(_in("kind", ("sync", "ingest", "analyze"))),
        CheckConstraint(_in("state", ("queued", "running", "retry_wait", "done", "failed"))),
        Index("ix_jobs_claim", "run_after", postgresql_where=text("state IN ('queued','retry_wait','running')")),
        # Aynı iş için aynı anda tek aktif kayıt: çift kuyruklama veritabanında engellenir.
        Index(
            "uq_jobs_active",
            "dedupe_key",
            unique=True,
            postgresql_where=text("state IN ('queued','retry_wait','running')"),
        ),
    )
    kind: Mapped[str]
    dedupe_key: Mapped[str]
    source_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("sources.id"))
    source_item_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("source_items.id"), index=True)
    incident_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("incidents.id"))
    payload: Mapped[dict[str, Any]] = mapped_column(default=dict)
    state: Mapped[str] = mapped_column(default="queued")
    attempts: Mapped[int] = mapped_column(default=0)
    max_attempts: Mapped[int] = mapped_column(default=5)
    run_after: Mapped[datetime] = mapped_column(default=utcnow)
    lease_until: Mapped[datetime | None]
    worker_id: Mapped[str | None]
    last_error_code: Mapped[str | None]
    last_error: Mapped[str | None]
    finished_at: Mapped[datetime | None]
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))


case_seq = Sequence("incident_case_seq", metadata=Base.metadata)


class Incident(OrgMixin, Base):
    __tablename__ = "incidents"
    __table_args__ = (
        UniqueConstraint("organization_id", "provider", "group_key"),
        UniqueConstraint("organization_id", "case_no"),
        CheckConstraint(_in("source_severity", SEVERITIES)),
        CheckConstraint(_in("workflow_status", WORKFLOW)),
        Index("ix_incidents_org_received", "organization_id", "received_at"),
    )
    case_no: Mapped[str]
    provider: Mapped[str]
    group_key: Mapped[str]
    provider_incident_id: Mapped[str | None]
    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sources.id"))
    title: Mapped[str]
    rule_name: Mapped[str | None]
    event_type: Mapped[str] = mapped_column(default="other")
    process_name: Mapped[str | None]
    source_system: Mapped[str | None]
    source_severity: Mapped[str] = mapped_column(default="UNKNOWN")
    workflow_status: Mapped[str] = mapped_column(default="open")
    ai_assessment: Mapped[str | None]
    ai_status: Mapped[str] = mapped_column(default="pending")
    current_verdict: Mapped[str | None]
    verdict_stale: Mapped[bool] = mapped_column(default=False)
    evidence_version: Mapped[int] = mapped_column(default=0)
    evidence_counter: Mapped[int] = mapped_column(default=0)
    has_gaps: Mapped[bool] = mapped_column(default=False)
    unseen_update: Mapped[bool] = mapped_column(default=False)
    event_at: Mapped[datetime | None]
    received_at: Mapped[datetime]
    first_reviewed_at: Mapped[datetime | None]
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)


class EvidenceVersion(OrgMixin, Base):
    __tablename__ = "evidence_versions"
    __table_args__ = (UniqueConstraint("incident_id", "version"),)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    source_item_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("source_items.id"))
    version: Mapped[int]
    subject: Mapped[str]
    description: Mapped[str | None]
    content_hash: Mapped[str]
    sent_at: Mapped[datetime | None]
    received_at: Mapped[datetime]
    warnings: Mapped[list[Any]] = mapped_column(default=list)
    attachments: Mapped[list[Any]] = mapped_column(default=list)
    mask_policy_version: Mapped[int]
    redaction_counts: Mapped[dict[str, Any]] = mapped_column(default=dict)


class EvidenceRow(OrgMixin, Base):
    __tablename__ = "evidence_rows"
    __table_args__ = (UniqueConstraint("incident_id", "ref"),)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    evidence_version_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("evidence_versions.id"), index=True)
    ref: Mapped[str]
    ordinal: Mapped[int]
    kind: Mapped[str]
    label: Mapped[str]
    source_ref: Mapped[str]
    data: Mapped[dict[str, Any]]
    row_hash: Mapped[str]


class EntityToken(OrgMixin, Base):
    """Takma ad eşlemesi. Asıl değer saklanmaz; yalnız anahtarlı HMAC ve vaka içi token tutulur."""

    __tablename__ = "entity_tokens"
    __table_args__ = (
        UniqueConstraint("incident_id", "entity_class", "value_hmac"),
        Index("ix_entity_tokens_org_hmac", "organization_id", "value_hmac"),
    )
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    entity_class: Mapped[str]
    value_hmac: Mapped[str]
    token: Mapped[str]


class Analysis(OrgMixin, Base):
    __tablename__ = "analyses"
    __table_args__ = (CheckConstraint(_in("status", ("completed", "blocked", "invalid", "error"))),)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    evidence_version: Mapped[int]
    sequence: Mapped[int]
    status: Mapped[str]
    provider: Mapped[str]
    model: Mapped[str]
    is_mock: Mapped[bool]
    prompt_version: Mapped[str]
    mask_policy_version: Mapped[int]
    input_fingerprint: Mapped[str]
    result: Mapped[dict[str, Any] | None]
    problems: Mapped[list[Any]] = mapped_column(default=list)
    omitted: Mapped[dict[str, Any]] = mapped_column(default=dict)
    retrieved_cases: Mapped[list[Any]] = mapped_column(default=list)
    input_tokens: Mapped[int | None]
    output_tokens: Mapped[int | None]
    cost_usd: Mapped[float | None]
    latency_ms: Mapped[int | None]
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))


class AnalystReview(OrgMixin, Base):
    __tablename__ = "analyst_reviews"
    __table_args__ = (
        UniqueConstraint("incident_id", "version"),
        CheckConstraint(_in("verdict", VERDICTS)),
        Index("uq_reviews_active", "incident_id", unique=True, postgresql_where=text("is_active")),
    )
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    version: Mapped[int]
    verdict: Mapped[str]
    rationale: Mapped[str]
    verification_steps: Mapped[str | None]
    evidence_refs: Mapped[list[Any]]
    evidence_version: Mapped[int]
    ai_assessment_at_review: Mapped[str | None]
    analyst_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    is_active: Mapped[bool] = mapped_column(default=True)


class AnalystNote(OrgMixin, Base):
    __tablename__ = "analyst_notes"
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    author_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    body: Mapped[str]


class KnowledgeItem(OrgMixin, Base):
    __tablename__ = "knowledge_items"
    __table_args__ = (
        CheckConstraint(_in("status", ("suggested", "approved", "revoked", "superseded"))),
        Index("uq_knowledge_approved", "incident_id", unique=True, postgresql_where=text("status = 'approved'")),
        Index("ix_knowledge_search", "search_vector", postgresql_using="gin"),
    )
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    review_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("analyst_reviews.id"))
    status: Mapped[str] = mapped_column(default="suggested")
    title: Mapped[str]
    body: Mapped[str]
    verdict: Mapped[str]
    rule_name: Mapped[str | None]
    event_type: Mapped[str]
    process_name: Mapped[str | None]
    source_system: Mapped[str | None]
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    decided_at: Mapped[datetime | None]
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)
    search_vector: Mapped[Any] = mapped_column(
        TSVECTOR,
        Computed("to_tsvector('turkish', coalesce(title,'') || ' ' || coalesce(body,''))", persisted=True),
        deferred=True,
    )


class AuditEvent(Base):
    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_org_at", "organization_id", "at"),)
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(default=utcnow)
    organization_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("organizations.id"))
    actor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    actor: Mapped[str]
    action: Mapped[str] = mapped_column(index=True)
    object_type: Mapped[str | None]
    object_id: Mapped[str | None] = mapped_column(index=True)
    detail: Mapped[dict[str, Any]] = mapped_column(default=dict)


class ProviderConfig(OrgMixin, Base):
    __tablename__ = "provider_configs"
    __table_args__ = (
        UniqueConstraint("organization_id", "provider"),
        Index("uq_provider_active", "organization_id", unique=True, postgresql_where=text("is_active")),
    )
    provider: Mapped[str]
    model: Mapped[str]
    endpoint: Mapped[str | None]
    secret_ref: Mapped[str | None]
    options: Mapped[dict[str, Any]] = mapped_column(default=dict)  # Copilot: Entra kimlikleri; sır değildir
    is_active: Mapped[bool] = mapped_column(default=False)
    egress_approved: Mapped[bool] = mapped_column(default=False)
    approval_note: Mapped[str | None]
    approved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    approved_at: Mapped[datetime | None]
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


class MaskPolicy(OrgMixin, Base):
    __tablename__ = "mask_policies"
    __table_args__ = (
        UniqueConstraint("organization_id", "version"),
        Index("uq_mask_policy_active", "organization_id", unique=True, postgresql_where=text("is_active")),
    )
    version: Mapped[int]
    settings: Mapped[dict[str, Any]]
    is_active: Mapped[bool] = mapped_column(default=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
