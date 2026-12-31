"""OneDrive klasörünü kullanıcının kendi oturumuyla okuma (authorization code + PKCE, istemci sırrı yok).

Token'lar yalnız bu sürecin belleğindedir: veritabanına, loga ya da tarayıcıya yazılmaz; uygulama yeniden başlayınca
kaybolur. Olağan bağlantı uygulama oturumuna bağlıdır ve refresh token istemez. Kullanıcı düzenli eşitlemeyi seçerse
offline_access istenir; bağlantı oturumdan bağımsız sürer, "Bağlantıyı kes" ya da yeniden başlatmayla biter.
API tek süreç çalışmalıdır.
"""

import base64
import hashlib
import hmac
import logging
import re
import secrets
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import audit
from app.core.auth import Principal, require
from app.core.config import Settings, get_settings
from app.core.db import get_db, session_scope
from app.core.errors import PermissionRequiredError
from app.core.models import Membership, Source, User, UserSession, utcnow
from app.integrations.graph.client import DELEGATED_TOKEN, REQUIRED_ROLE, check_scopes
from app.integrations.graph.connection import effective

log = logging.getLogger("infrapilot.onedrive")
SCOPES = f"openid profile https://graph.microsoft.com/{REQUIRED_ROLE}"
COOKIE = "infrapilot_onedrive"
PATH = "/api/v1/onedrive"
_RETURN = re.compile(r"^/(?:soc|soc/incidents|settings/connections)$")


@dataclass
class _Token:
    value: str = field(repr=False)
    account: str = field(repr=False)
    expires: float
    refresh: str | None = field(default=None, repr=False)
    source_id: uuid.UUID | None = None


@dataclass
class _Pending:
    session_id: uuid.UUID
    verifier: str = field(repr=False)
    nonce: str = field(repr=False)
    back: str
    expires: float
    background: bool = False


_lock = threading.Lock()
_renewing = threading.Lock()
_wake = threading.Event()  # bağlantı kesilince düzenli eşitleme beklemeden durur
_polling: set[uuid.UUID] = set()
_tokens: dict[uuid.UUID, _Token] = {}  # anahtar: oturum; düzenli eşitlemede kurum
_pending: dict[str, _Pending] = {}


def _sweep() -> None:
    now = time.time()
    for store in (_tokens, _pending):
        for k in [k for k, v in store.items() if v.expires <= now and not getattr(v, "refresh", None)]:  # type: ignore[attr-defined]
            del store[k]  # type: ignore[attr-defined]


def current(key: uuid.UUID) -> _Token | None:
    with _lock:
        _sweep()
        tok = _tokens.get(key)
    if tok and tok.refresh and tok.expires <= time.time():
        return _renew(key, tok)
    return tok


def _renew(key: uuid.UUID, old: _Token) -> _Token | None:
    """Düzenli eşitlemenin token'ını yeniler. Reddedilirse bağlantı düşer; ağ hatasında sonraki tura kalır."""
    with _renewing:
        with _lock:
            now = _tokens.get(key)
        if now is not old:
            return now  # başka iş parçacığı yeniledi ya da bağlantı kesildi
        assert old.source_id
        with session_scope() as db:
            src = db.get(Source, old.source_id)
            s = effective(src, get_settings()) if src else None
        if not s or not s.graph_delegated:
            forget(key)
            return None
        try:
            with onedrive_http() as http:
                r = http.post(
                    f"https://login.microsoftonline.com/{s.graph_tenant_id}/oauth2/v2.0/token",
                    data={
                        "client_id": s.graph_client_id,
                        "grant_type": "refresh_token",
                        "refresh_token": old.refresh,
                        "scope": f"{SCOPES} offline_access",
                    },
                )
            if r.status_code >= 500 or r.status_code == 429:
                return None
            r.raise_for_status()
            data = r.json()
            check_scopes(data["access_token"])
            new = _Token(
                data["access_token"],
                old.account,
                time.time() + min(int(data["expires_in"]), 86_400) - 60,
                data.get("refresh_token") or old.refresh,
                old.source_id,
            )
        except httpx.TransportError:
            return None
        except (httpx.HTTPError, PermissionRequiredError, KeyError, TypeError, ValueError):
            log.warning("onedrive_renew_refused")
            with _lock:
                if _tokens.get(key) is old:
                    del _tokens[key]
            return None
        with _lock:
            if _tokens.get(key) is not old:
                return None  # yenilenirken bağlantı kesildi
            _tokens[key] = new
        return new


def forget(key: uuid.UUID) -> None:
    with _lock:
        _tokens.pop(key, None)
    _wake.set()


def forget_all() -> None:
    with _lock:
        _tokens.clear()
        _pending.clear()
    _wake.set()


def _source(db: Session, org_id: uuid.UUID) -> Source | None:
    return db.scalar(select(Source).where(Source.organization_id == org_id, Source.kind == "graph").limit(1))


def _settings(db: Session, org_id: uuid.UUID, s: Settings) -> Settings:
    src = _source(db, org_id)
    return effective(src, s) if src else s


def key_for(p: Principal) -> uuid.UUID:
    """Oturumun kendi bağlantısı, yoksa kurumun düzenli eşitleme bağlantısı."""
    with _lock:
        return p.org_id if p.session_id not in _tokens and p.org_id in _tokens else p.session_id


@contextmanager
def use(key: uuid.UUID) -> Iterator[None]:
    """Blok içinde Graph istemcisi bu bağlantının token'ını kullanır."""
    tok = current(key)
    mark = DELEGATED_TOKEN.set(tok.value if tok else None)
    try:
        yield
    finally:
        DELEGATED_TOKEN.reset(mark)


_syncing: set[uuid.UUID] = set()


def run_sync(source_id: uuid.UUID, key: uuid.UUID, settings: Settings) -> None:
    """Kaynağın işlerini bu süreçte çalıştırır: token worker'a verilmez. Oturum biterse kalan işler sonraki basışa kalır."""
    from app.worker.main import run_once

    with _lock:
        if source_id in _syncing:
            return
        _syncing.add(source_id)

    def work() -> None:
        try:
            while current(key):
                with use(key):
                    if not run_once(settings, f"onedrive:{key.hex[:8]}", only_source=source_id):
                        break
        except Exception:
            log.exception("onedrive_sync_error")
        finally:
            with _lock:
                _syncing.discard(source_id)

    threading.Thread(target=work, name="onedrive-sync", daemon=True).start()


def _poll(source_id: uuid.UUID, key: uuid.UUID) -> None:
    """Düzenli eşitleme: bağlantı durdukça kaynağın aralığıyla sıraya iş koyar."""
    from app.worker import queue

    while True:
        settings = get_settings()
        seconds = 180
        if current(key):
            try:
                with session_scope() as db:
                    src = db.get(Source, source_id)
                    if not src or src.organization_id != key:
                        forget(key)
                        break
                    seconds = src.poll_seconds
                    if src.enabled:
                        queue.enqueue(
                            db,
                            org_id=key,
                            kind="sync",
                            dedupe_key=f"sync:{source_id}",
                            source_id=source_id,
                            max_attempts=1,
                        )
                run_sync(source_id, key, settings)
            except Exception:
                log.exception("onedrive_poll_error")
        if _wake.wait(seconds):
            _wake.clear()
        with _lock:
            alive = key in _tokens
            if not alive:
                _polling.discard(key)
        if not alive:
            with session_scope() as db:
                src = db.get(Source, source_id)
                if src and src.health == "connected":
                    src.health, src.health_detail = "permission_required", "Microsoft oturumu bekleniyor"
            return


def start_polling(source_id: uuid.UUID, key: uuid.UUID) -> None:
    with _lock:
        if key in _polling:
            return
        _polling.add(key)
    threading.Thread(target=_poll, args=(source_id, key), name="onedrive-poll", daemon=True).start()


def onedrive_http() -> httpx.Client:
    return httpx.Client(timeout=15)


router = APIRouter(prefix=PATH, tags=["platform"])
Use = Depends(require("job:retry"))


class OneDriveStatus(BaseModel):
    delegated: bool
    signed_in: bool
    account: str | None


class OneDriveLoginIn(BaseModel):
    back: str = Field("/soc/incidents", max_length=80)


class OneDriveLogin(BaseModel):
    url: str


@router.get("")
def status(
    p: Principal = Depends(require("incident:read")),
    db: Session = Depends(get_db),
    s: Settings = Depends(get_settings),
) -> OneDriveStatus:
    s = _settings(db, p.org_id, s)
    tok = current(key_for(p))
    return OneDriveStatus(delegated=s.graph_delegated, signed_in=bool(tok), account=tok.account if tok else None)


@router.post("/login")
def login(
    body: OneDriveLoginIn,
    response: Response,
    p: Principal = Use,
    db: Session = Depends(get_db),
    s: Settings = Depends(get_settings),
) -> OneDriveLogin:
    s = _settings(db, p.org_id, s)
    if not s.graph_delegated or not (s.graph_tenant_id and s.graph_client_id):
        raise HTTPException(409, "OneDrive oturumu yapılandırılmadı")
    src = _source(db, p.org_id)
    background = bool(src and src.config.get("connection") and src.config.get("auto_sync"))
    state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
    with _lock:
        _sweep()
        _pending[state] = _Pending(
            p.session_id,
            verifier,
            nonce,
            body.back if _RETURN.match(body.back) else "/soc/incidents",
            time.time() + 600,
            background,
        )
    # Oturum çerezi SameSite=Strict olabildiğinden Microsoft'tan dönüş bu kısa ömürlü çerezle eşlenir.
    response.set_cookie(
        COOKIE, state, max_age=600, httponly=True, secure=s.cookie_secure, samesite="lax", path=PATH + "/callback"
    )
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return OneDriveLogin(
        url=f"https://login.microsoftonline.com/{s.graph_tenant_id}/oauth2/v2.0/authorize?"
        + urlencode(
            {
                "client_id": s.graph_client_id,
                "response_type": "code",
                "response_mode": "query",
                "scope": f"{SCOPES} offline_access" if background else SCOPES,
                "redirect_uri": f"{s.public_origin}{PATH}/callback",
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
    )


@router.get("/callback", include_in_schema=False)
def callback(
    request: Request,
    code: str = "",
    state: str = "",
    db: Session = Depends(get_db),
    s: Settings = Depends(get_settings),
    http: httpx.Client = Depends(onedrive_http),
) -> RedirectResponse:
    if not state or not hmac.compare_digest(request.cookies.get(COOKIE, "").encode(), state.encode()):
        raise HTTPException(400, "Oturum açma isteği geçersiz")
    with _lock:
        _sweep()
        pend = _pending.pop(state, None)
    sess = db.get(UserSession, pend.session_id) if pend else None
    if not pend or not sess or sess.revoked_at or sess.expires_at <= utcnow():
        raise HTTPException(400, "Oturum açma isteği geçersiz")
    user = db.get_one(User, sess.user_id)
    org_id = _org_of(db, sess)
    src = _source(db, org_id)
    s = _settings(db, org_id, s)
    result = "ok"
    try:
        tok = _exchange(http, s, code, pend, user)
        if tok.refresh and src:
            tok.source_id = src.id
            with _lock:
                _tokens[org_id] = tok
            start_polling(src.id, org_id)
        else:
            with _lock:
                _tokens[pend.session_id] = tok
    except _Denied as e:
        result = e.reason
    audit.record(
        db,
        "onedrive.signin",
        org_id=org_id,
        actor=user.display_name,
        actor_id=user.id,
        result=result,
    )
    r = RedirectResponse(f"{pend.back}?onedrive={result}", status_code=302)
    r.delete_cookie(COOKIE, path=PATH + "/callback")
    return r


@router.post("/logout", status_code=204)
def logout(p: Principal = Use) -> None:
    forget(p.session_id)
    forget(p.org_id)


def _org_of(db: Session, sess: UserSession) -> uuid.UUID:
    return db.get_one(Membership, sess.membership_id).organization_id


class _Denied(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _claims(token: str) -> dict[str, Any]:
    """Token'lar TLS ile doğrudan Microsoft'tan alınır; burada yalnız kendi yetkimizi daraltmak için okunur."""
    return jwt.decode(token, options={"verify_signature": False})


def _exchange(http: httpx.Client, s: Settings, code: str, pend: _Pending, user: User) -> _Token:
    if not code:
        raise _Denied("cancelled")
    try:
        r = http.post(
            f"https://login.microsoftonline.com/{s.graph_tenant_id}/oauth2/v2.0/token",
            data={
                "client_id": s.graph_client_id,
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": pend.verifier,
                "redirect_uri": f"{s.public_origin}{PATH}/callback",
                "scope": f"{SCOPES} offline_access" if pend.background else SCOPES,
            },
        )
        r.raise_for_status()
        data = r.json()
        ident, access = _claims(data["id_token"]), _claims(data["access_token"])
        expires = time.time() + min(int(data["expires_in"]), 86_400) - 60
    except (httpx.HTTPError, jwt.PyJWTError, KeyError, TypeError, ValueError) as e:
        raise _Denied("failed") from e
    if (
        not hmac.compare_digest(str(ident.get("nonce", "")).encode(), pend.nonce.encode())
        or ident.get("aud") != s.graph_client_id
        or not (ident.get("tid") == access.get("tid") == s.graph_tenant_id)
    ):
        raise _Denied("failed")
    # Uygulamaya Entra ile giren kişi başka bir hesabın klasörünü bağlayamaz.
    if s.auth_mode == "oidc" and str(ident.get("oid", "")) != user.external_subject:
        raise _Denied("wrong_account")
    try:
        check_scopes(data["access_token"])
    except PermissionRequiredError as e:
        raise _Denied("no_consent" if e.code == "GRAPH_CONSENT_MISSING" else "too_broad") from e
    account = str(ident.get("preferred_username") or ident.get("name") or "")
    return _Token(data["access_token"], account, expires, data.get("refresh_token") if pend.background else None)
