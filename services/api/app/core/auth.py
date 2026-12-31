"""Oturum, CSRF, rol ve kurum kapsamı. Varsayılan ret: her uç nokta açıkça bir izin ister."""

import base64
import hashlib
import hmac
import secrets
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import audit
from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.models import Membership, Organization, Role, User, UserSession, utcnow
from app.core.ratelimit import login_limiter, write_limiter

COOKIE = "infrapilot_session"
OIDC_COOKIE = "infrapilot_oidc"

_VIEWER = ["incident:read", "knowledge:read"]
ROLES: dict[str, list[str]] = {
    "viewer": _VIEWER,
    "analyst": [
        *_VIEWER,
        "review:write",
        "note:write",
        "incident:reprocess",
        "knowledge:decide",
        "job:read",
        "job:retry",
        "source:read",
        "incident:audit",
        "incident:export",
        "egress:preview",
    ],
    "admin": [
        *_VIEWER,
        "job:read",
        "job:retry",
        "source:read",
        "source:manage",
        "policy:manage",
        "provider:manage",
        "user:manage",
        "audit:read",
        "incident:audit",
        "egress:preview",
    ],
}


@dataclass(frozen=True)
class Principal:
    user_id: uuid.UUID
    name: str
    org_id: uuid.UUID
    org_name: str
    role: str
    permissions: frozenset[str]
    session_id: uuid.UUID
    csrf: str
    is_demo: bool

    def can(self, perm: str) -> bool:
        return perm in self.permissions


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class CsrfError(HTTPException):
    """Sekmedeki belirteç çerezdeki oturuma ait değil; arayüz bu kodla oturumu yeniden okur."""

    code = "CSRF"

    def __init__(self) -> None:
        super().__init__(403, "CSRF doğrulaması başarısız")


def current_user(
    request: Request, db: Session = Depends(get_db, scope="function"), settings: Settings = Depends(get_settings)
) -> Principal:
    token = request.cookies.get(COOKIE)
    row = (
        db.execute(
            select(UserSession, User, Membership, Organization, Role)
            .join(User, User.id == UserSession.user_id)
            .join(Membership, Membership.id == UserSession.membership_id)
            .join(Organization, Organization.id == Membership.organization_id)
            .join(Role, Role.name == Membership.role)
            .where(
                UserSession.token_hash == _hash(token),
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > utcnow(),
                User.is_active,
            )
        ).first()
        if token
        else None
    )
    if not row:
        raise HTTPException(401, "Oturum gerekli")
    sess, user, member, org, role = row
    if user.is_demo and settings.auth_mode != "demo":
        raise HTTPException(401, "Oturum gerekli")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        if origin is not None and origin != settings.public_origin:
            raise HTTPException(403, "Geçersiz istek kaynağı")
        if not hmac.compare_digest(request.headers.get("x-csrf-token", "").encode(), sess.csrf_token.encode()):
            raise CsrfError
        if not write_limiter.allow(str(user.id)):
            raise HTTPException(429, "Çok fazla istek", headers={"Retry-After": "60"})
    perms = set(role.permissions) | ({"raw:read"} if member.raw_access else set())
    return Principal(
        user.id,
        user.display_name,
        org.id,
        org.name,
        member.role,
        frozenset(perms),
        sess.id,
        sess.csrf_token,
        org.is_demo,
    )


def require(perm: str) -> Callable[..., Principal]:
    def dep(p: Principal = Depends(current_user)) -> Principal:
        if not p.can(perm):
            raise HTTPException(403, "Bu işlem için yetkiniz yok")
        return p

    dep.permission = perm  # type: ignore[attr-defined]
    return dep


def _start_session(
    db: Session, response: Response, user: User, member: Membership, settings: Settings, method: str
) -> UserSession:
    token = secrets.token_urlsafe(32)
    sess = UserSession(
        token_hash=_hash(token),
        csrf_token=secrets.token_urlsafe(24),
        user_id=user.id,
        membership_id=member.id,
        expires_at=utcnow() + timedelta(minutes=settings.session_ttl_minutes),
    )
    db.add(sess)
    audit.record(
        db, "auth.login", org_id=member.organization_id, actor=user.display_name, actor_id=user.id, method=method
    )
    response.set_cookie(
        COOKIE,
        token,
        max_age=settings.session_ttl_minutes * 60,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax" if method == "oidc" else "strict",
        path="/",
    )
    return sess


router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class DemoUser(BaseModel):
    id: uuid.UUID
    name: str
    role: str
    raw_access: bool


class AuthConfig(BaseModel):
    mode: str
    environment: str
    demo_users: list[DemoUser]


class Me(BaseModel):
    id: uuid.UUID
    name: str
    organization: str
    role: str
    permissions: list[str]
    csrf_token: str
    is_demo: bool


class DemoLogin(BaseModel):
    user_id: uuid.UUID


@router.get("/config")
def auth_config(
    db: Session = Depends(get_db, scope="function"), settings: Settings = Depends(get_settings)
) -> AuthConfig:
    users = []
    if settings.auth_mode == "demo":
        users = [
            DemoUser(id=u.id, name=u.display_name, role=m.role, raw_access=m.raw_access)
            for u, m in db.execute(
                select(User, Membership)
                .join(Membership, Membership.user_id == User.id)
                .join(Organization, Organization.id == Membership.organization_id)
                .where(User.is_demo, User.is_active, Organization.is_demo)
                .order_by(User.created_at, User.email)
            )
        ]
    return AuthConfig(mode=settings.auth_mode, environment=settings.app_env, demo_users=users)


@router.post("/demo-login")
def demo_login(
    body: DemoLogin,
    request: Request,
    response: Response,
    db: Session = Depends(get_db, scope="function"),
    settings: Settings = Depends(get_settings),
) -> Me:
    if settings.auth_mode != "demo" or settings.app_env == "production":
        raise HTTPException(404, "Bulunamadı")
    if request.headers.get("origin") not in (None, settings.public_origin):
        raise HTTPException(403, "Geçersiz istek kaynağı")
    if not login_limiter.allow(request.client.host if request.client else "?"):
        raise HTTPException(429, "Çok fazla deneme", headers={"Retry-After": "60"})
    row = db.execute(
        select(User, Membership, Organization, Role)
        .join(Membership, Membership.user_id == User.id)
        .join(Organization, Organization.id == Membership.organization_id)
        .join(Role, Role.name == Membership.role)
        .where(User.id == body.user_id, User.is_demo, User.is_active, Organization.is_demo)
    ).first()
    if not row:
        raise HTTPException(404, "Demo kullanıcısı bulunamadı")
    user, member, org, role = row
    sess = _start_session(db, response, user, member, settings, "demo")
    perms = [*role.permissions, *(["raw:read"] if member.raw_access else [])]
    return Me(
        id=user.id,
        name=user.display_name,
        organization=org.name,
        role=member.role,
        permissions=perms,
        csrf_token=sess.csrf_token,
        is_demo=org.is_demo,
    )


@router.get("/me")
def me(p: Principal = Depends(current_user)) -> Me:
    return Me(
        id=p.user_id,
        name=p.name,
        organization=p.org_name,
        role=p.role,
        permissions=sorted(p.permissions),
        csrf_token=p.csrf,
        is_demo=p.is_demo,
    )


@router.post("/logout", status_code=204)
def logout(
    response: Response, p: Principal = Depends(current_user), db: Session = Depends(get_db, scope="function")
) -> None:
    db.get_one(UserSession, p.session_id).revoked_at = utcnow()
    from app.core import copilot_auth, onedrive_auth  # döngüsel içe aktarma

    for m in (copilot_auth, onedrive_auth):
        m.SIGNIN.forget(p.session_id)
    audit.record(db, "auth.logout", org_id=p.org_id, actor=p.name, actor_id=p.user_id)
    response.delete_cookie(COOKIE, path="/")


# --- Entra ID OIDC (authorization code + PKCE). Kullanıcılar önceden tanımlı olmalıdır; otomatik kayıt yoktur. ---
def oidc_http() -> httpx.Client:
    return httpx.Client(timeout=15)


def _authority(s: Settings) -> str:
    return f"https://login.microsoftonline.com/{s.oidc_tenant_id}"


@router.get("/oidc/login", include_in_schema=False)
def oidc_login(settings: Settings = Depends(get_settings)) -> RedirectResponse:
    if settings.auth_mode != "oidc":
        raise HTTPException(404, "Bulunamadı")
    state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    r = RedirectResponse(
        f"{_authority(settings)}/oauth2/v2.0/authorize?"
        + urlencode(
            {
                "client_id": settings.oidc_client_id,
                "response_type": "code",
                "scope": "openid profile",
                "state": state,
                "nonce": nonce,
                "redirect_uri": f"{settings.public_origin}/api/v1/auth/oidc/callback",
                "response_mode": "query",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        ),
        status_code=302,
    )
    r.set_cookie(
        OIDC_COOKIE,
        f"{state}.{nonce}.{verifier}",
        max_age=600,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/api/v1/auth/oidc",
    )
    return r


@router.get("/oidc/callback", include_in_schema=False)
def oidc_callback(
    request: Request,
    code: str = "",
    state: str = "",
    db: Session = Depends(get_db, scope="function"),
    settings: Settings = Depends(get_settings),
    http: httpx.Client = Depends(oidc_http),
) -> RedirectResponse:
    if settings.auth_mode != "oidc":
        raise HTTPException(404, "Bulunamadı")
    parts = request.cookies.get(OIDC_COOKIE, "").split(".")
    if len(parts) != 3 or not code or not hmac.compare_digest(parts[0].encode(), state.encode()):
        raise HTTPException(400, "Oturum açma isteği geçersiz")
    claims = _exchange(http, settings, code, parts[2])
    if not hmac.compare_digest(str(claims.get("nonce", "")).encode(), parts[1].encode()):
        raise HTTPException(400, "Oturum açma isteği geçersiz")
    row = db.execute(
        select(User, Membership)
        .join(Membership, Membership.user_id == User.id)
        .where(User.external_subject == str(claims.get("oid", "")), User.is_active, ~User.is_demo)
    ).first()
    if not row:
        audit.record(db, "auth.denied", org_id=None, method="oidc")
        db.commit()
        raise HTTPException(403, "Bu hesap uygulamada tanımlı değil")
    r = RedirectResponse("/", status_code=302)
    _start_session(db, r, *row, settings, "oidc")
    r.delete_cookie(OIDC_COOKIE, path="/api/v1/auth/oidc")
    return r


def _exchange(http: httpx.Client, s: Settings, code: str, verifier: str) -> dict[str, Any]:
    try:
        tok = http.post(
            f"{_authority(s)}/oauth2/v2.0/token",
            data={
                "client_id": s.oidc_client_id,
                "client_secret": s.read_secret(s.oidc_client_secret_ref) or "",
                "code": code,
                "grant_type": "authorization_code",
                "code_verifier": verifier,
                "redirect_uri": f"{s.public_origin}/api/v1/auth/oidc/callback",
            },
        )
        tok.raise_for_status()
        id_token = tok.json()["id_token"]
        keys = jwt.PyJWKSet.from_dict(http.get(f"{_authority(s)}/discovery/v2.0/keys").raise_for_status().json())
        kid = jwt.get_unverified_header(id_token)["kid"]
        key = next(k for k in keys.keys if k.key_id == kid)
        return jwt.decode(
            id_token,
            key.key,
            algorithms=["RS256"],
            audience=s.oidc_client_id,
            issuer=f"{_authority(s)}/v2.0",
            options={"require": ["exp", "iss", "aud", "nonce", "oid"]},
        )
    except (httpx.HTTPError, jwt.PyJWTError, KeyError, StopIteration, ValueError) as e:
        raise HTTPException(401, "Kimlik doğrulanamadı") from e
