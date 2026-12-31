"""OneDrive klasörünü kullanıcının kendi oturumuyla okuma ve kaynağın aralığıyla kendiliğinden eşitleme."""

import logging
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth import Principal, require
from app.core.config import Settings, get_settings
from app.core.db import get_db, session_scope
from app.core.models import Source
from app.core.ms_auth import App, SignIn
from app.integrations.graph.client import DELEGATED_TOKEN, REQUIRED_ROLE, check_scopes
from app.integrations.graph.connection import effective

log = logging.getLogger("infrapilot.onedrive")
PATH = "/api/v1/onedrive"
_wake = threading.Event()  # bağlantı kesilince düzenli eşitleme beklemeden durur
_polling: set[uuid.UUID] = set()


def _source(db: Session, org_id: uuid.UUID) -> Source | None:
    return db.scalar(select(Source).where(Source.organization_id == org_id, Source.kind == "graph").limit(1))


def _app(db: Session, org_id: uuid.UUID, s: Settings) -> App | None:
    src = _source(db, org_id)
    s = effective(src, s) if src else s
    ok = s.graph_delegated and s.graph_tenant_id and s.graph_client_id
    return App(s.graph_tenant_id, s.graph_client_id) if ok else None


def onedrive_http() -> httpx.Client:
    return httpx.Client(timeout=15)


SIGNIN = SignIn(
    "onedrive",
    PATH,
    f"openid profile https://graph.microsoft.com/{REQUIRED_ROLE}",
    check_scopes,
    _app,
    lambda: onedrive_http(),
    _wake.set,
)


@contextmanager
def use(key: uuid.UUID) -> Iterator[None]:
    """Blok içinde Graph istemcisi bu bağlantının token'ını kullanır."""
    tok = SIGNIN.current(key)
    mark = DELEGATED_TOKEN.set(tok.value if tok else None)
    try:
        yield
    finally:
        DELEGATED_TOKEN.reset(mark)


_syncing: set[uuid.UUID] = set()


def run_sync(source_id: uuid.UUID, key: uuid.UUID, settings: Settings) -> None:
    """Kaynağın işlerini bu süreçte çalıştırır: token worker'a verilmez. Oturum biterse kalan işler sonraki basışa kalır."""
    from app.worker.main import run_once

    with SIGNIN.lock:
        if source_id in _syncing:
            return
        _syncing.add(source_id)

    def work() -> None:
        try:
            while SIGNIN.current(key):
                with use(key):
                    if not run_once(settings, f"onedrive:{key.hex[:8]}", only_source=source_id):
                        break
        except Exception:
            log.exception("onedrive_sync_error")
        finally:
            with SIGNIN.lock:
                _syncing.discard(source_id)

    threading.Thread(target=work, name="onedrive-sync", daemon=True).start()


def _poll(source_id: uuid.UUID, key: uuid.UUID) -> None:
    """Düzenli eşitleme: bağlantı durdukça kaynağın aralığıyla sıraya iş koyar."""
    from app.worker import queue

    while True:
        settings = get_settings()
        seconds = 180
        if SIGNIN.current(key):
            try:
                with session_scope() as db:
                    src = db.get(Source, source_id)
                    if not src or src.organization_id != key:
                        SIGNIN.forget(key)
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
        with SIGNIN.lock:
            alive = key in SIGNIN.tokens
            if not alive:
                _polling.discard(key)
        if not alive:
            with session_scope() as db:
                src = db.get(Source, source_id)
                if src and src.health == "connected":
                    src.health, src.health_detail = "permission_required", "Microsoft oturumu bekleniyor"
            return


def start_polling(source_id: uuid.UUID, key: uuid.UUID) -> None:
    with SIGNIN.lock:
        if key in _polling:
            return
        _polling.add(key)
    threading.Thread(target=_poll, args=(source_id, key), name="onedrive-poll", daemon=True).start()


router = APIRouter(prefix=PATH, tags=["platform"])
Use = Depends(require("job:retry"))


class OneDriveStatus(BaseModel):
    delegated: bool
    signed_in: bool
    account: str | None


class SignInIn(BaseModel):
    back: str = Field("/soc/incidents", max_length=80)


class SignInUrl(BaseModel):
    url: str


@router.get("")
def status(
    p: Principal = Depends(require("incident:read")),
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
) -> OneDriveStatus:
    tok = SIGNIN.current(SIGNIN.key_for(p))
    return OneDriveStatus(
        delegated=_app(db, p.org_id, s) is not None, signed_in=bool(tok), account=tok.account if tok else None
    )


@router.post("/login")
def login(
    body: SignInIn,
    response: Response,
    p: Principal = Use,
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
) -> SignInUrl:
    if not (app := _app(db, p.org_id, s)):
        raise HTTPException(409, "OneDrive oturumu yapılandırılmadı")
    src = _source(db, p.org_id)
    background = bool(src and src.config.get("connection") and src.config.get("auto_sync"))
    return SignInUrl(url=SIGNIN.begin(response, p, app, s, body.back, background))


@router.get("/callback", include_in_schema=False)
def callback(
    request: Request,
    code: str = "",
    state: str = "",
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
    http: httpx.Client = Depends(onedrive_http),
) -> RedirectResponse:
    r, org_id, key = SIGNIN.finish(request, code, state, db, s, http)
    if key == org_id and (src := _source(db, org_id)):
        start_polling(src.id, org_id)
    return r


@router.post("/logout", status_code=204)
def logout(p: Principal = Use) -> None:
    SIGNIN.forget(p.session_id)
    SIGNIN.forget(p.org_id)
