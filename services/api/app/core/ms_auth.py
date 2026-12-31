"""Kullanıcının kendi Microsoft oturumu (authorization code + PKCE, istemci sırrı yok). OneDrive ve Copilot ayrı ayrı
kullanır; her birinin Entra kaydı ve kapsamı kendine aittir.

Token'lar yalnız bu sürecin belleğindedir: veritabanına, loga ya da tarayıcıya yazılmaz; uygulama yeniden başlayınca
kaybolur. Olağan bağlantı uygulama oturumuna bağlıdır ve refresh token istemez. Kullanıcı aralıklı çalışmayı seçerse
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
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, NamedTuple
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.core import audit
from app.core.auth import Principal
from app.core.config import Settings, get_settings
from app.core.db import session_scope
from app.core.errors import PermissionRequiredError
from app.core.models import Membership, User, UserSession, utcnow

log = logging.getLogger("infrapilot.ms_auth")
_RETURN = re.compile(r"^/(?:soc|soc/incidents(?:/[0-9a-f-]{36})?|settings/(?:connections|ai))$")


class App(NamedTuple):
    """Entra uygulama kaydı. Kimlikler sır değildir."""

    tenant_id: str
    client_id: str


@dataclass
class Token:
    value: str = field(repr=False)
    account: str = field(repr=False)
    expires: float
    refresh: str | None = field(default=None, repr=False)


@dataclass
class _Pending:
    session_id: uuid.UUID
    verifier: str = field(repr=False)
    nonce: str = field(repr=False)
    back: str
    expires: float
    background: bool = False


class _Denied(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _claims(token: str) -> dict[str, Any]:
    """Token'lar TLS ile doğrudan Microsoft'tan alınır; burada yalnız kendi yetkimizi daraltmak için okunur."""
    return jwt.decode(token, options={"verify_signature": False})


class SignIn:
    def __init__(
        self,
        name: str,
        path: str,
        scopes: str,
        check: Callable[[str], None],
        app_of: Callable[[Session, uuid.UUID, Settings], App | None],
        http: Callable[[], httpx.Client],
        on_forget: Callable[[], None] = lambda: None,
    ) -> None:
        self.name, self.path, self.scopes, self.check, self.app_of = name, path, scopes, check, app_of
        self.http, self.on_forget = http, on_forget
        self.cookie = f"infrapilot_{name}"
        self.lock, self._renewing = threading.Lock(), threading.Lock()
        self.tokens: dict[uuid.UUID, Token] = {}  # anahtar: oturum; aralıklı çalışmada kurum
        self.pending: dict[str, _Pending] = {}

    def _sweep(self) -> None:
        now = time.time()
        for k in [k for k, v in self.tokens.items() if v.expires <= now and not v.refresh]:
            del self.tokens[k]
        for s in [s for s, v in self.pending.items() if v.expires <= now]:
            del self.pending[s]

    def current(self, key: uuid.UUID) -> Token | None:
        with self.lock:
            self._sweep()
            tok = self.tokens.get(key)
        if tok and tok.refresh and tok.expires <= time.time():
            return self._renew(key, tok)
        return tok

    def key_for(self, p: Principal) -> uuid.UUID:
        """Oturumun kendi bağlantısı, yoksa kurumun aralıklı çalışma bağlantısı."""
        with self.lock:
            return p.org_id if p.session_id not in self.tokens and p.org_id in self.tokens else p.session_id

    def forget(self, key: uuid.UUID) -> None:
        with self.lock:
            self.tokens.pop(key, None)
        self.on_forget()

    def forget_all(self) -> None:
        with self.lock:
            self.tokens.clear()
            self.pending.clear()
        self.on_forget()

    def _scope(self, background: bool) -> str:
        return f"{self.scopes} offline_access" if background else self.scopes

    def _renew(self, key: uuid.UUID, old: Token) -> Token | None:
        """Reddedilirse bağlantı düşer; ağ hatasında sonraki tura kalır."""
        with self._renewing:
            with self.lock:
                now = self.tokens.get(key)
            if now is not old:
                return now  # başka iş parçacığı yeniledi ya da bağlantı kesildi
            with session_scope() as db:
                app = self.app_of(db, key, get_settings())
            if not app:
                self.forget(key)
                return None
            try:
                with self.http() as http:
                    r = http.post(
                        f"https://login.microsoftonline.com/{app.tenant_id}/oauth2/v2.0/token",
                        data={
                            "client_id": app.client_id,
                            "grant_type": "refresh_token",
                            "refresh_token": old.refresh,
                            "scope": self._scope(True),
                        },
                    )
                if r.status_code >= 500 or r.status_code == 429:
                    return None
                r.raise_for_status()
                data = r.json()
                self.check(data["access_token"])
                new = Token(
                    data["access_token"],
                    old.account,
                    time.time() + min(int(data["expires_in"]), 86_400) - 60,
                    data.get("refresh_token") or old.refresh,
                )
            except httpx.TransportError:
                return None
            except (httpx.HTTPError, PermissionRequiredError, KeyError, TypeError, ValueError):
                log.warning("%s_renew_refused", self.name)
                with self.lock:
                    if self.tokens.get(key) is old:
                        del self.tokens[key]
                return None
            with self.lock:
                if self.tokens.get(key) is not old:
                    return None  # yenilenirken bağlantı kesildi
                self.tokens[key] = new
            return new

    def begin(self, response: Response, p: Principal, app: App, s: Settings, back: str, background: bool) -> str:
        state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
        with self.lock:
            self._sweep()
            self.pending[state] = _Pending(
                p.session_id,
                verifier,
                nonce,
                back if _RETURN.match(back) else "/soc/incidents",
                time.time() + 600,
                background,
            )
        # Oturum çerezi SameSite=Strict olabildiğinden Microsoft'tan dönüş bu kısa ömürlü çerezle eşlenir.
        response.set_cookie(
            self.cookie,
            state,
            max_age=600,
            httponly=True,
            secure=s.cookie_secure,
            samesite="lax",
            path=self.path + "/callback",
        )
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        return f"https://login.microsoftonline.com/{app.tenant_id}/oauth2/v2.0/authorize?" + urlencode(
            {
                "client_id": app.client_id,
                "response_type": "code",
                "response_mode": "query",
                "scope": self._scope(background),
                "redirect_uri": f"{s.public_origin}{self.path}/callback",
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )

    def finish(
        self, request: Request, code: str, state: str, db: Session, s: Settings, http: httpx.Client
    ) -> tuple[RedirectResponse, uuid.UUID, uuid.UUID | None]:
        """Dönüş yanıtı, kurum ve (başarılıysa) token'ın anahtarı."""
        if not state or not hmac.compare_digest(request.cookies.get(self.cookie, "").encode(), state.encode()):
            raise HTTPException(400, "Oturum açma isteği geçersiz")
        with self.lock:
            self._sweep()
            pend = self.pending.pop(state, None)
        sess = db.get(UserSession, pend.session_id) if pend else None
        if not pend or not sess or sess.revoked_at or sess.expires_at <= utcnow():
            raise HTTPException(400, "Oturum açma isteği geçersiz")
        user = db.get_one(User, sess.user_id)
        org_id = db.get_one(Membership, sess.membership_id).organization_id
        app = self.app_of(db, org_id, s)
        result, key = "ok", None
        try:
            if not app:
                raise _Denied("failed")
            tok = self._exchange(http, s, app, code, pend, user)
            key = org_id if tok.refresh else pend.session_id
            with self.lock:
                self.tokens[key] = tok
        except _Denied as e:
            result = e.reason
        audit.record(db, f"{self.name}.signin", org_id=org_id, actor=user.display_name, actor_id=user.id, result=result)
        r = RedirectResponse(f"{pend.back}?{self.name}={result}", status_code=302)
        r.delete_cookie(self.cookie, path=self.path + "/callback")
        return r, org_id, key

    def _exchange(self, http: httpx.Client, s: Settings, app: App, code: str, pend: _Pending, user: User) -> Token:
        if not code:
            raise _Denied("cancelled")
        try:
            r = http.post(
                f"https://login.microsoftonline.com/{app.tenant_id}/oauth2/v2.0/token",
                data={
                    "client_id": app.client_id,
                    "grant_type": "authorization_code",
                    "code": code,
                    "code_verifier": pend.verifier,
                    "redirect_uri": f"{s.public_origin}{self.path}/callback",
                    "scope": self._scope(pend.background),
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
            or ident.get("aud") != app.client_id
            or not (ident.get("tid") == access.get("tid") == app.tenant_id)
        ):
            raise _Denied("failed")
        # Uygulamaya Entra ile giren kişi başka bir hesabı bağlayamaz.
        if s.auth_mode == "oidc" and str(ident.get("oid", "")) != user.external_subject:
            raise _Denied("wrong_account")
        try:
            self.check(data["access_token"])
        except PermissionRequiredError as e:
            raise _Denied("no_consent" if e.code.endswith("CONSENT_MISSING") else "too_broad") from e
        account = str(ident.get("preferred_username") or ident.get("name") or "")
        return Token(data["access_token"], account, expires, data.get("refresh_token") if pend.background else None)
