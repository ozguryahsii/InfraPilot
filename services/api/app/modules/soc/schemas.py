from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

Verdict = Literal["true_positive", "benign_true_positive", "false_positive", "inconclusive"]
Workflow = Literal["open", "reviewing", "resolved"]


class Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class In(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class IncidentRow(Out):
    id: UUID
    case_no: str
    provider: str
    provider_incident_id: str | None
    title: str
    rule_name: str | None
    event_type: str
    source_severity: str
    workflow_status: str
    ai_assessment: str | None
    ai_status: str
    current_verdict: str | None
    verdict_stale: bool
    evidence_version: int
    has_gaps: bool
    unseen_update: bool
    received_at: datetime
    updated_at: datetime


class IncidentPage(BaseModel):
    items: list[IncidentRow]
    total: int
    page: int
    page_size: int


class EvidenceVersionOut(Out):
    id: UUID
    version: int
    subject: str
    description: str | None
    content_hash: str
    sent_at: datetime | None
    received_at: datetime
    created_at: datetime
    warnings: list[dict[str, Any]]
    attachments: list[dict[str, Any]]
    mask_policy_version: int
    redaction_counts: dict[str, int]
    source_item_id: UUID


class AnalysisOut(Out):
    id: UUID
    sequence: int
    evidence_version: int
    status: str
    provider: str
    model: str
    is_mock: bool
    prompt_version: str
    mask_policy_version: int
    input_fingerprint: str
    result: dict[str, Any] | None
    problems: list[str]
    omitted: dict[str, Any]
    retrieved_cases: list[dict[str, Any]]
    input_tokens: int | None
    output_tokens: int | None
    cost_usd: float | None
    latency_ms: int | None
    created_at: datetime


class ReviewOut(Out):
    id: UUID
    version: int
    verdict: str
    rationale: str
    verification_steps: str | None
    evidence_refs: list[str]
    evidence_version: int
    ai_assessment_at_review: str | None
    is_active: bool
    created_at: datetime
    analyst: str


class NoteOut(Out):
    id: UUID
    body: str
    author: str
    created_at: datetime


class SourceItemOut(Out):
    id: UUID
    name: str
    size: int | None
    state: str
    error_code: str | None
    created_at: datetime
    updated_at: datetime


class IncidentDetail(IncidentRow):
    process_name: str | None
    source_system: str | None
    source_name: str
    event_at: datetime | None
    first_reviewed_at: datetime | None
    versions: list[EvidenceVersionOut]
    latest_analysis: AnalysisOut | None
    analyses: list[AnalysisOut]
    reviews: list[ReviewOut]
    notes: list[NoteOut]
    items: list[SourceItemOut]


class EvidenceOut(Out):
    id: UUID
    ref: str
    kind: str
    label: str
    source_ref: str
    data: dict[str, Any]
    row_hash: str
    evidence_version: int


class SimilarCase(BaseModel):
    case_id: str
    incident_id: UUID
    knowledge_id: UUID
    title: str
    verdict: str
    lesson: str
    received_at: datetime
    reasons: list[str]
    differences: list[str]
    score: float


class ReviewIn(In):
    verdict: Verdict
    rationale: str = Field(min_length=10, max_length=4000)
    evidence_refs: list[str] = Field(min_length=1, max_length=50)
    verification_steps: str | None = Field(None, max_length=4000)


class WorkflowIn(In):
    status: Workflow


class NoteIn(In):
    body: str = Field(min_length=1, max_length=4000)


class RawIn(In):
    reason: str = Field(min_length=10, max_length=500)
    version: int | None = None


class RawOut(BaseModel):
    version: int
    subject: str
    text: str
    truncated: bool


class JobRef(BaseModel):
    job_id: UUID | None
    queued: bool


class JobOut(Out):
    id: UUID
    new_items: int | None = None
    kind: str
    state: str
    attempts: int
    max_attempts: int
    last_error_code: str | None
    last_error: str | None
    created_at: datetime
    run_after: datetime
    finished_at: datetime | None
    source_item_id: UUID | None
    item_name: str | None = None
    item_remote_id: str | None = None
    item_state: str | None = None
    item_error: str | None = None
    incident_id: UUID | None = None
    case_no: str | None = None


class JobPage(BaseModel):
    items: list[JobOut]
    total: int
    page: int
    page_size: int


_GUID = r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$"
_ITEM = r"^[A-Za-z0-9!_.\-]{3,300}$"


class GraphConnection(In):
    tenant_id: str = Field(pattern=_GUID)
    client_id: str = Field(pattern=_GUID)
    drive_id: str = Field(pattern=_ITEM)
    folder_id: str = Field(pattern=_ITEM)
    outside_item_id: str | None = Field(None, pattern=_ITEM)
    senders: list[Annotated[str, Field(pattern=r"^[^@\s]*@[^@\s]+\.[^@\s]+$", max_length=254)]] = Field(
        min_length=1, max_length=20
    )
    auto_sync: bool = False  # açıkken kaynak, seçili aralıkla kendiliğinden eşitlenir
    auto_analyze: bool = False  # kapalıyken AI'ya yalnız "Yorumla" düğmesiyle gönderilir


class SourceOut(BaseModel):
    id: UUID
    kind: str
    name: str
    provider: str
    enabled: bool
    poll_seconds: int
    health: str
    health_detail: str | None
    last_sync_at: datetime | None
    last_success_at: datetime | None
    next_poll_at: datetime | None
    last_test: dict[str, Any] | None
    identifiers: dict[str, str]
    pending_demo_items: bool
    own_signin: bool
    auto_sync: bool
    auto_analyze: bool
    connection: GraphConnection | None
    connection_locked: str | None


class SourceIn(In):
    enabled: bool | None = None
    poll_seconds: int | None = Field(None, ge=120, le=300)


class Metrics(BaseModel):
    total: int
    open_critical_high: int
    awaiting_review: int
    analyzed: int
    analyzed_pct: float | None
    avg_review_seconds: float | None
    reviewed: int
    daily: list[dict[str, Any]]
    verdicts: dict[str, int]
    evidence_gap: int
    ai_disagreement: int
    unprocessed_files: int
    parser_success_pct: float | None
    approved_knowledge: int


class KnowledgeOut(BaseModel):
    id: UUID
    incident_id: UUID
    case_no: str
    status: str
    title: str
    body: str
    verdict: str
    rule_name: str | None
    event_type: str
    process_name: str | None
    review_version: int
    review_versions: int
    analyst: str
    decided_by: str | None
    decided_at: datetime | None
    created_at: datetime
    used_in: int


class KnowledgePage(BaseModel):
    items: list[KnowledgeOut]
    total: int
    page: int
    page_size: int
    approved: int
    suggested: int
    last_feedback_at: datetime | None


class KnowledgeIn(In):
    action: Literal["approve", "revoke", "edit"]
    body: str | None = Field(None, max_length=8000)


class AuditOut(Out):
    id: int
    at: datetime
    actor: str
    action: str
    object_type: str | None
    object_id: str | None
    detail: dict[str, Any]


class AuditPage(BaseModel):
    items: list[AuditOut]
    total: int
    page: int
    page_size: int


class ProviderOut(BaseModel):
    provider: str
    available: bool
    external: bool
    model: str
    endpoint: str | None
    secret_ref: str | None
    secret_present: bool
    tenant_id: str | None
    client_id: str | None
    is_active: bool
    egress_approved: bool
    approval_note: str | None
    approved_at: datetime | None
    blockers: list[str]


class ProviderIn(In):
    model: str | None = Field(None, max_length=120, pattern=r"^[\w./:-]*$")
    endpoint: str | None = Field(None, max_length=300)
    secret_ref: str | None = Field(None, max_length=80, pattern=r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")
    tenant_id: str | None = Field(None, pattern=_GUID)
    client_id: str | None = Field(None, pattern=_GUID)
    egress_approved: bool | None = None
    approval_note: str | None = Field(None, max_length=500)
    activate: bool = False


class PolicyOut(BaseModel):
    version: int
    settings: dict[str, Any]
    mandatory_classes: list[str]
    optional_classes: list[str]
    created_at: datetime


class PolicyIn(In):
    disabled_classes: list[str] = Field(default_factory=list, max_length=20)
    internal_domains: list[str] = Field(default_factory=list, max_length=200)
    organization_terms: list[str] = Field(default_factory=list, max_length=500)
    customer_terms: list[str] = Field(default_factory=list, max_length=2000)
    allow_public_ioc_egress: bool = False
    acknowledge_risk: bool = False


class MaskTestIn(In):
    text: str = Field(max_length=5000)


class MaskTestOut(BaseModel):
    masked: str
    egress: str
    counts: dict[str, int]
    blocked_reasons: list[str]
    policy_version: int


class EgressPreview(BaseModel):
    payload: dict[str, Any]
    blocked_reasons: list[str]
    policy_version: int
    omitted: dict[str, Any]
    characters: int


class UserOut(BaseModel):
    membership_id: UUID
    name: str
    role: str
    raw_access: bool
    is_self: bool


class UserIn(In):
    role: Literal["viewer", "analyst", "admin"] | None = None
    raw_access: bool | None = None
