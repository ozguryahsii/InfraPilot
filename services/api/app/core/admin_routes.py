"""Platform ortak yönetimi: denetim, AI sağlayıcısı, maskeleme politikası, kullanıcılar."""

from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session

from app.ai import registry
from app.core import audit, copilot_auth
from app.core.auth import Principal, current_user, require
from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.models import AuditEvent, MaskPolicy, Membership, ProviderConfig, User, utcnow
from app.modules.soc import schemas
from app.modules.soc.ingest import active_policy
from app.security.egress import prepare
from app.security.masking import DEFAULT_POLICY, MANDATORY_CLASSES, OPTIONAL_CLASSES, Masker

router = APIRouter(prefix="/api/v1", tags=["platform"])

MODULES = [
    {"key": "soc", "status": "active"},
    {"key": "patch", "status": "planned"},
    {"key": "infrastructure", "status": "planned"},
    {"key": "dr_bcm", "status": "planned"},
    {"key": "knowledge", "status": "planned"},
    {"key": "executive", "status": "planned"},
]


@router.get("/modules")
def modules(p: Principal = Depends(current_user)) -> list[dict[str, str]]:
    return MODULES


@router.get("/audit")
def list_audit(
    action: str = Query("", max_length=60),
    q: str = Query("", max_length=100),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    p: Principal = Depends(require("audit:read")),
    db: Session = Depends(get_db, scope="function"),
) -> schemas.AuditPage:
    from app.modules.soc.routes import like

    a = AuditEvent
    cond = [a.organization_id == p.org_id]
    if action:
        cond.append(a.action.like(like(action)[1:]))
    if q.strip():
        cond.append(or_(a.actor.ilike(like(q.strip())), a.detail["case_no"].astext.ilike(like(q.strip()))))
    total = db.scalar(select(func.count()).select_from(a).where(*cond)) or 0
    rows = db.scalars(
        select(a).where(*cond).order_by(a.at.desc(), a.id.desc()).offset((page - 1) * page_size).limit(page_size)
    )
    return schemas.AuditPage(
        items=[schemas.AuditOut.model_validate(r) for r in rows], total=total, page=page, page_size=page_size
    )


# --- AI sağlayıcısı ---
def _provider_out(name: str, cfg: ProviderConfig | None, s: Settings, p: Principal) -> schemas.ProviderOut:
    meta: dict[str, Any] = registry.CATALOG[name]
    show_ids = p.can("provider:manage")
    shadow = cfg or ProviderConfig(
        provider=name, model=meta["default_model"], endpoint=None, secret_ref=None, egress_approved=False
    )
    return schemas.ProviderOut(
        provider=name,
        available=meta["available"],
        external=meta["external"],
        model=shadow.model,
        endpoint=shadow.endpoint,
        secret_ref=shadow.secret_ref,
        secret_present=bool(s.read_secret(shadow.secret_ref or "")),
        tenant_id=(shadow.options or {}).get("tenant_id") if show_ids else None,
        client_id=(shadow.options or {}).get("client_id") if show_ids else None,
        is_active=bool(cfg and cfg.is_active),
        egress_approved=shadow.egress_approved,
        approval_note=shadow.approval_note,
        approved_at=shadow.approved_at,
        blockers=registry.blockers(shadow, s, p.is_demo),
    )


@router.get("/ai/providers")
def list_providers(
    p: Principal = Depends(require("incident:read")),
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
) -> list[schemas.ProviderOut]:
    cfgs = {c.provider: c for c in db.scalars(select(ProviderConfig).where(ProviderConfig.organization_id == p.org_id))}
    return [_provider_out(n, cfgs.get(n), s, p) for n in registry.CATALOG]


@router.put("/ai/providers/{name}")
def update_provider(
    name: str,
    body: schemas.ProviderIn,
    p: Principal = Depends(require("provider:manage")),
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
) -> schemas.ProviderOut:
    meta = registry.CATALOG.get(name)
    if not meta or not meta["available"]:
        raise HTTPException(409, "Bu sağlayıcı bu sürümde kullanılamaz")
    cfg = db.scalar(
        select(ProviderConfig)
        .where(ProviderConfig.organization_id == p.org_id, ProviderConfig.provider == name)
        .with_for_update()
    )
    if not cfg:
        cfg = ProviderConfig(
            organization_id=p.org_id, provider=name, model=meta["default_model"], egress_approved=False, is_active=False
        )
        db.add(cfg)
    before = (cfg.model, cfg.endpoint, dict(cfg.options or {}))
    if name != "mock":
        if name == "copilot":
            ids = {k: v for k in ("tenant_id", "client_id") if (v := getattr(body, k))}
            cfg.options = {**(cfg.options or {}), **ids}
        elif body.model is not None:
            cfg.model = body.model
        if body.endpoint is not None and name == "openai_compatible":
            u = urlsplit(body.endpoint)
            if body.endpoint and (
                u.scheme not in ("https", "http") or not u.hostname or u.username or u.query or u.fragment
            ):
                raise HTTPException(422, "Geçersiz uç nokta adresi")
            cfg.endpoint = body.endpoint or None
        if body.secret_ref is not None:
            cfg.secret_ref = body.secret_ref
        changed = (cfg.model, cfg.endpoint, dict(cfg.options or {})) != before
        if name == "copilot" and changed:
            copilot_auth.SIGNIN.forget_all()  # eski uygulama kaydıyla alınmış oturumlar
        if changed and cfg.egress_approved and body.egress_approved is not True:
            cfg.egress_approved, cfg.approved_at = False, None  # onay belirli uç nokta ve modele aittir
        if body.egress_approved is True:
            if len(body.approval_note or "") < 10:
                raise HTTPException(422, "Onay için kurum onay kaydını açıklayan bir not girin")
            cfg.egress_approved, cfg.approval_note, cfg.approved_by, cfg.approved_at = (
                True,
                body.approval_note,
                p.user_id,
                utcnow(),
            )
        elif body.egress_approved is False:
            cfg.egress_approved, cfg.approved_at = False, None
    if body.activate:
        if b := registry.blockers(cfg, s, p.is_demo):
            raise HTTPException(409, "Sağlayıcı etkinleştirilemez: " + ", ".join(b))
        db.execute(update(ProviderConfig).where(ProviderConfig.organization_id == p.org_id).values(is_active=False))
        db.flush()
        cfg.is_active = True
    db.flush()
    audit.record(
        db,
        "provider.updated",
        org_id=p.org_id,
        actor=p.name,
        actor_id=p.user_id,
        object_type="provider",
        object_id=name,
        model=cfg.model,
        egress_approved=cfg.egress_approved,
        is_active=cfg.is_active,
    )
    return _provider_out(name, cfg, s, p)


# --- Maskeleme politikası ---
def _policy_out(m: MaskPolicy) -> schemas.PolicyOut:
    return schemas.PolicyOut(
        version=m.version,
        settings={**DEFAULT_POLICY, **m.settings},
        mandatory_classes=list(MANDATORY_CLASSES),
        optional_classes=list(OPTIONAL_CLASSES),
        created_at=m.created_at,
    )


@router.get("/masking/policy")
def get_policy(
    p: Principal = Depends(require("policy:manage")), db: Session = Depends(get_db, scope="function")
) -> schemas.PolicyOut:
    return _policy_out(active_policy(db, p.org_id))


@router.put("/masking/policy")
def put_policy(
    body: schemas.PolicyIn,
    p: Principal = Depends(require("policy:manage")),
    db: Session = Depends(get_db, scope="function"),
) -> schemas.PolicyOut:
    if bad := set(body.disabled_classes) - set(OPTIONAL_CLASSES):
        raise HTTPException(422, f"Kapatılamayan veya bilinmeyen sınıf: {', '.join(sorted(bad))}")
    cur = active_policy(db, p.org_id)
    old = {**DEFAULT_POLICY, **cur.settings}
    weaker = (
        bool(set(body.disabled_classes) - set(old["disabled_classes"]))
        or (body.allow_public_ioc_egress and not old["allow_public_ioc_egress"])
        or any(
            set(old[k]) - set(getattr(body, k)) for k in ("internal_domains", "organization_terms", "customer_terms")
        )
    )
    if weaker and not body.acknowledge_risk:
        raise HTTPException(409, "Bu değişiklik korumayı zayıflatır; riski onaylamadan kaydedilemez")
    cur.is_active = False
    db.flush()
    new = MaskPolicy(
        organization_id=p.org_id,
        version=cur.version + 1,
        created_by=p.user_id,
        created_at=utcnow(),
        settings={**old, **body.model_dump(exclude={"acknowledge_risk"})},
    )
    db.add(new)
    db.flush()
    # Sözlük terimleri hassastır: denetime değerleri değil sayıları yazılır.
    audit.record(
        db,
        "policy.updated",
        org_id=p.org_id,
        actor=p.name,
        actor_id=p.user_id,
        object_type="mask_policy",
        object_id=new.version,
        weakened=weaker,
        disabled_classes=body.disabled_classes,
        public_ioc=body.allow_public_ioc_egress,
        organization_terms=len(body.organization_terms),
        customer_terms=len(body.customer_terms),
    )
    return _policy_out(new)


@router.post("/masking/test")
def test_masking(
    body: schemas.MaskTestIn,
    p: Principal = Depends(require("policy:manage")),
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
) -> schemas.MaskTestOut:
    pol = active_policy(db, p.org_id)
    m = Masker(s.pseudonym_key, str(p.org_id), pol.settings, pol.version)
    masked = m.text(body.text)
    e = prepare({"text": masked}, pol.settings)
    return schemas.MaskTestOut(
        masked=masked,
        egress=e.body["text"],
        counts=dict(m.counts),
        blocked_reasons=e.reasons,
        policy_version=pol.version,
    )


# --- Kullanıcılar ---
@router.get("/users")
def list_users(
    p: Principal = Depends(require("user:manage")), db: Session = Depends(get_db, scope="function")
) -> list[schemas.UserOut]:
    return [
        schemas.UserOut(
            membership_id=m.id, name=u.display_name, role=m.role, raw_access=m.raw_access, is_self=u.id == p.user_id
        )
        for m, u in db.execute(
            select(Membership, User)
            .join(User, User.id == Membership.user_id)
            .where(Membership.organization_id == p.org_id)
            .order_by(User.display_name)
        )
    ]


@router.patch("/users/{mid}")
def update_user(
    mid: UUID,
    body: schemas.UserIn,
    p: Principal = Depends(require("user:manage")),
    db: Session = Depends(get_db, scope="function"),
) -> schemas.UserOut:
    row = db.execute(
        select(Membership, User)
        .join(User, User.id == Membership.user_id)
        .where(Membership.id == mid, Membership.organization_id == p.org_id)
    ).first()
    if not row:
        raise HTTPException(404, "Kullanıcı bulunamadı")
    m, u = row
    if u.id == p.user_id:
        raise HTTPException(409, "Kendi yetkinizi değiştiremezsiniz")
    changes = body.model_dump(exclude_none=True)
    for k, v in changes.items():
        setattr(m, k, v)
    audit.record(
        db,
        "user.updated",
        org_id=p.org_id,
        actor=p.name,
        actor_id=p.user_id,
        object_type="membership",
        object_id=m.id,
        **changes,
    )
    return schemas.UserOut(membership_id=m.id, name=u.display_name, role=m.role, raw_access=m.raw_access, is_self=False)
