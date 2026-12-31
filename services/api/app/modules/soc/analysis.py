"""Analiz: maskeli kanıt + onaylı hafıza → çıkış kapısı → sağlayıcı → doğrulama."""

import hashlib
import json
import logging
import time
import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ai import copilot, registry
from app.ai.prompt import PROMPT_VERSION
from app.ai.schema import JSON_SCHEMA, validate_output
from app.core import audit
from app.core.config import Settings
from app.core.errors import ProcessingError, RetryableError
from app.core.logging import event
from app.core.models import (
    Analysis,
    EvidenceRow,
    EvidenceVersion,
    Incident,
    Organization,
    ProviderConfig,
    SourceItem,
    utcnow,
)
from app.modules.soc.ingest import active_policy, set_state
from app.modules.soc.retrieval import find_similar
from app.security.egress import EgressPayload, prepare, residual_scan
from app.security.masking import TOKEN_RE

log = logging.getLogger("infrapilot.analysis")


def build_case(
    db: Session, inc: Incident, settings: Settings
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """Modele gidecek asgari veri. Bütçe aşılırsa önce örnek satırlar çıkarılır ve bu açıkça yazılır."""
    versions = db.scalars(
        select(EvidenceVersion).where(EvidenceVersion.incident_id == inc.id).order_by(EvidenceVersion.version.desc())
    ).all()
    vmap = {v.id: v.version for v in versions}
    rows = db.scalars(select(EvidenceRow).where(EvidenceRow.incident_id == inc.id).order_by(EvidenceRow.ordinal)).all()
    prio = {"fields": 0, "text": 1, "csv_aggregate": 2, "csv_row": 3}
    ordered = sorted(rows, key=lambda r: (prio.get(r.kind, 9), -vmap[r.evidence_version_id], r.ordinal))
    cfg = db.scalar(
        select(ProviderConfig).where(ProviderConfig.organization_id == inc.organization_id, ProviderConfig.is_active)
    )
    budget = settings.ai_max_input_chars
    if cfg and cfg.provider == "copilot":
        budget = min(budget, copilot.MAX_INPUT_CHARS)
    evidence, used, omitted = [], 0, 0
    for r in ordered:
        e = {
            "id": r.ref,
            "kind": r.kind,
            "source": r.label,
            "evidence_version": vmap[r.evidence_version_id],
            "data": r.data,
        }
        size = len(json.dumps(e, ensure_ascii=False))
        if used + size > budget:
            omitted += 1
            continue
        used += size
        evidence.append(e)
    warnings = [{**w, "evidence_version": v.version} for v in versions for w in v.warnings]
    if omitted:
        warnings.append({"code": "EVIDENCE_OMITTED_FOR_BUDGET", "count": omitted})
    similar = find_similar(db, inc)
    body = {
        "case": {
            "case_id": inc.case_no,
            "provider_incident_id": inc.provider_incident_id,
            "title": inc.title,
            "rule": inc.rule_name,
            "event_type": inc.event_type,
            "source_severity": inc.source_severity,
            "source_system": inc.source_system,
            "event_at": inc.event_at.isoformat() if inc.event_at else None,
            "evidence_versions": inc.evidence_version,
        },
        "evidence": evidence,
        "warnings": warnings,
        # Başka vakanın HOST_001'i bu vakanınkiyle karışmasın diye geçmiş kayıttaki token'lar genelleştirilir.
        "similar_cases": [
            {
                **{k: s[k] for k in ("case_id", "verdict", "reasons", "differences")},
                **{k: TOKEN_RE.sub(lambda m: f"[{m.group(0).rsplit('_', 1)[0]}]", s[k]) for k in ("title", "lesson")},
            }
            for s in similar
        ],
    }
    return body, {"rows": omitted, "total": len(rows)}, similar


def active_provider(db: Session, org_id: uuid.UUID) -> ProviderConfig:
    cfg = db.scalar(select(ProviderConfig).where(ProviderConfig.organization_id == org_id, ProviderConfig.is_active))
    if not cfg:
        raise ProcessingError("AI_NOT_CONFIGURED", "Aktif AI sağlayıcısı yok")
    return cfg


def preview(db: Session, inc: Incident, settings: Settings) -> tuple[EgressPayload, dict[str, Any]]:
    body, omitted, _ = build_case(db, inc, settings)
    return prepare(body, active_policy(db, inc.organization_id).settings), omitted


def analyze_incident(
    db: Session,
    incident_id: uuid.UUID,
    settings: Settings,
    *,
    requested_by: uuid.UUID | None = None,
    item_id: uuid.UUID | None = None,
) -> Analysis:
    inc = db.get_one(Incident, incident_id)
    org = db.get_one(Organization, inc.organization_id)
    cfg = active_provider(db, org.id)
    policy = active_policy(db, org.id)
    version = inc.evidence_version
    body, omitted, similar = build_case(db, inc, settings)
    payload = prepare(body, policy.settings)
    reasons = payload.reasons + registry.blockers(cfg, settings, org.is_demo)
    rec = Analysis(
        id=uuid.uuid4(),
        organization_id=org.id,
        incident_id=inc.id,
        evidence_version=version,
        sequence=0,
        status="blocked",
        provider=cfg.provider,
        model=cfg.model,
        is_mock=cfg.provider == "mock",
        prompt_version=PROMPT_VERSION,
        mask_policy_version=policy.version,
        input_fingerprint=hashlib.sha256(payload.serialized.encode()).hexdigest(),
        problems=reasons,
        omitted=omitted,
        requested_by=requested_by,
        retrieved_cases=[
            {k: s[k] for k in ("case_id", "incident_id", "knowledge_id", "reasons", "differences", "verdict")}
            for s in similar
        ],
    )

    if not reasons:
        _rate_limit(db, org.id, settings, cfg.provider)
        provider = registry.build(cfg, settings, org.is_demo)
        rules = policy.settings
        db.commit()  # ağ çağrısı sırasında veritabanı işlemi açık tutulmaz
        started = time.monotonic()
        try:
            for _ in range(2):  # geçersiz çıktı için tek tekrar
                res = provider.analyze(payload.body, JSON_SCHEMA)
                out, problems = validate_output(res.raw, payload.body, payload.serialized)
                if getattr(provider, "reads_work_data", False) and res.raw is not None:
                    # Model kullanıcının postasına erişebildiğinden yanıt da kalıntı taramasından geçer.
                    if leaked := residual_scan(json.dumps(res.raw, ensure_ascii=False), rules):
                        out, problems = None, leaked
                rec.model = res.model
                for f in ("input_tokens", "output_tokens", "cost_usd"):
                    if (v := getattr(res, f)) is not None:
                        setattr(rec, f, (getattr(rec, f) or 0) + v)
                if out:
                    rec.status, rec.result, rec.problems = "completed", payload.restore(out.model_dump()), []
                    break
                rec.status, rec.problems = "invalid", problems
        except RetryableError:
            raise
        except ProcessingError as e:
            rec.status, rec.problems = "error", [e.code]
        rec.latency_ms = int((time.monotonic() - started) * 1000)

    inc = db.get_one(Incident, incident_id, with_for_update=True, populate_existing=True)
    rec.sequence = (db.scalar(select(func.max(Analysis.sequence)).where(Analysis.incident_id == inc.id)) or 0) + 1
    db.add(rec)
    if version == inc.evidence_version:  # daha yeni kanıt geldiyse onun analizi belirleyicidir
        inc.ai_status = rec.status
        inc.ai_assessment = rec.result["ai_assessment"] if rec.result else None
    if item_id and (item := db.get(SourceItem, item_id)) and item.state in ("queued", "retry_wait", "failed"):
        if rec.status == "completed":
            set_state(db, item, "analyzed")
        set_state(db, item, "review_required", None if rec.status == "completed" else f"AI_{rec.status.upper()}")
    audit.record(
        db,
        "analysis." + rec.status,
        org_id=org.id,
        actor_id=requested_by,
        object_type="incident",
        object_id=inc.id,
        case_no=inc.case_no,
        provider=rec.provider,
        model=rec.model,
        prompt_version=rec.prompt_version,
        policy_version=policy.version,
        fingerprint=rec.input_fingerprint[:16],
        problems=[p[:60] for p in rec.problems[:10]],
    )
    event(log, "analysis_finished", case=inc.case_no, status=rec.status, provider=rec.provider)
    return rec


def _rate_limit(db: Session, org_id: uuid.UUID, settings: Settings, provider: str) -> None:
    if provider == "mock":
        return
    from datetime import timedelta

    n = (
        db.scalar(
            select(func.count())
            .select_from(Analysis)
            .where(
                Analysis.organization_id == org_id,
                Analysis.provider == provider,
                Analysis.status != "blocked",
                Analysis.created_at > utcnow() - timedelta(minutes=1),
            )
        )
        or 0
    )
    if n >= settings.ai_requests_per_minute:
        raise RetryableError("AI_LOCAL_RATE_LIMIT", "Yerel AI istek sınırı", retry_after=30)
