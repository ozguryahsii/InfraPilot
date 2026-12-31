"""Copilot'a kullanıcının kendi oturumuyla bağlanma. Yorumlama işleri bu süreçte çalışır: token worker'a verilmez."""

import logging
import threading
import uuid

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai import copilot, registry
from app.core.auth import Principal, require
from app.core.config import Settings, get_settings
from app.core.db import get_db, session_scope
from app.core.models import IngestionJob, ProviderConfig, Source
from app.core.ms_auth import App, SignIn
from app.core.onedrive_auth import SignInIn, SignInUrl

log = logging.getLogger("infrapilot.copilot")
PATH = "/api/v1/ai/copilot"
IDLE_SECONDS = 5.0
_wake = threading.Event()
_running: set[uuid.UUID] = set()
_again: set[uuid.UUID] = set()


def _config(db: Session, org_id: uuid.UUID) -> ProviderConfig | None:
    return db.scalar(
        select(ProviderConfig).where(
            ProviderConfig.organization_id == org_id, ProviderConfig.provider == "copilot", ProviderConfig.is_active
        )
    )


def _app(db: Session, org_id: uuid.UUID, s: Settings) -> App | None:
    o = cfg.options if (cfg := _config(db, org_id)) else {}
    return App(o["tenant_id"], o["client_id"]) if o.get("tenant_id") and o.get("client_id") else None


def copilot_http() -> httpx.Client:
    return httpx.Client(timeout=15)


SIGNIN = SignIn(
    "copilot",
    PATH,
    " ".join(["openid profile", *(f"https://graph.microsoft.com/{x}" for x in sorted(copilot.REQUIRED_SCOPES))]),
    copilot.check_scopes,
    _app,
    lambda: copilot_http(),
    _wake.set,
)


def _automatic(db: Session, org_id: uuid.UUID) -> bool:
    """Yönetici en az bir kaynakta kendiliğinden yorumlamayı açtı mı?"""
    srcs = db.scalars(select(Source).where(Source.organization_id == org_id, Source.enabled))
    return any(x.config.get("auto_analyze") is True for x in srcs)


def _waiting(org_id: uuid.UUID) -> bool:
    with session_scope() as db:
        return bool(
            db.scalar(
                select(IngestionJob.id)
                .where(
                    IngestionJob.organization_id == org_id,
                    IngestionJob.kind == "analyze",
                    IngestionJob.state.in_(("queued", "retry_wait")),
                )
                .limit(1)
            )
        )


def run_analyses(org_id: uuid.UUID, key: uuid.UUID, settings: Settings) -> None:
    """Kurumun yorumlama işlerini sırayla Copilot'a gönderir. Aralıklı bağlantıda yeni işleri beklemeyi sürdürür."""
    from app.worker.main import run_once

    with SIGNIN.lock:
        if org_id in _running:
            _again.add(org_id)
            return
        _running.add(org_id)

    def work() -> None:
        while True:
            try:
                while tok := SIGNIN.current(key):
                    mark = copilot.TOKEN.set(tok.value)
                    copilot.REJECTED.set(False)
                    try:
                        busy = run_once(settings, f"copilot:{key.hex[:8]}", copilot_org=org_id)
                    finally:
                        copilot.TOKEN.reset(mark)
                    if copilot.REJECTED.get():
                        SIGNIN.forget(key)  # yeniden oturum açılana kadar iş alınmaz
                    if busy:
                        continue
                    if not tok.refresh and not _waiting(org_id):
                        break
                    if _wake.wait(IDLE_SECONDS):
                        _wake.clear()
            except Exception:
                log.exception("copilot_run_error")
            with SIGNIN.lock:
                again = org_id in _again
                _again.discard(org_id)
                if not again or key not in SIGNIN.tokens:
                    _running.discard(org_id)
                    return

    threading.Thread(target=work, name="copilot-run", daemon=True).start()


def active(db: Session, org_id: uuid.UUID) -> bool:
    return _config(db, org_id) is not None


def ready(p: Principal) -> bool:
    return SIGNIN.current(SIGNIN.key_for(p)) is not None


def kick(p: Principal, s: Settings) -> None:
    """İş kaydı işlenmiş (commit) olmalıdır."""
    run_analyses(p.org_id, SIGNIN.key_for(p), s)


router = APIRouter(prefix=PATH, tags=["platform"])
Use = Depends(require("incident:reprocess"))


class CopilotStatus(BaseModel):
    active: bool
    signed_in: bool
    account: str | None


@router.get("")
def status(
    p: Principal = Depends(require("incident:read")), db: Session = Depends(get_db, scope="function")
) -> CopilotStatus:
    tok = SIGNIN.current(SIGNIN.key_for(p))
    return CopilotStatus(active=active(db, p.org_id), signed_in=bool(tok), account=tok.account if tok else None)


@router.post("/login")
def login(
    body: SignInIn,
    response: Response,
    p: Principal = Use,
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
) -> SignInUrl:
    cfg, app = _config(db, p.org_id), _app(db, p.org_id, s)
    if not cfg or not app or registry.blockers(cfg, s, p.is_demo):
        raise HTTPException(409, "Copilot henüz kullanıma alınmadı")
    return SignInUrl(url=SIGNIN.begin(response, p, app, s, body.back, _automatic(db, p.org_id)))


@router.get("/callback", include_in_schema=False)
def callback(
    request: Request,
    code: str = "",
    state: str = "",
    db: Session = Depends(get_db, scope="function"),
    s: Settings = Depends(get_settings),
    http: httpx.Client = Depends(copilot_http),
) -> RedirectResponse:
    r, org_id, key = SIGNIN.finish(request, code, state, db, s, http)
    if key:
        run_analyses(org_id, key, s)
    return r


@router.post("/logout", status_code=204)
def logout(p: Principal = Use) -> None:
    SIGNIN.forget(p.session_id)
    SIGNIN.forget(p.org_id)
