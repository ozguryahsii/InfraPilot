"""Microsoft 365 Copilot adaptörü (Microsoft Graph beta, Copilot Chat API).

* Yalnız oturum açan kullanıcının kendi hesabıyla çalışır; uygulama (arka plan) yetkisi Microsoft tarafında yoktur.
* API yedi okuma iznini birden şart koşar (posta, Teams, SharePoint dahil). Bu dosya token'ı yalnız aşağıdaki iki
  Copilot adresine gönderir; başka hiçbir Graph adresi çağrılmaz.
* Web araması her iletide kapatılır. İş verisi aramasını kapatan belgelenmiş bir ayar yoktur; bu yüzden istem yalnız
  vaka verisini kullanmasını söyler ve posta, dosya ya da sohbetten alıntı yapan yanıt reddedilir.
* Veri iletinin içindedir: `additionalContext` alanının modelce dikkate alınmadığı görüldü.
"""

import json
from contextvars import ContextVar
from typing import Any
from urllib.parse import quote

import httpx
import jwt

from app.ai.base import ProviderResult
from app.ai.prompt import SYSTEM_PROMPT, user_message
from app.core.errors import PermissionRequiredError, ProcessingError, RetryableError

HOST = "graph.microsoft.com"
ENDPOINT = f"https://{HOST}/beta/copilot"
MODEL = "Microsoft 365 Copilot"
MAX_INPUT_CHARS = 12_000  # ileti boyu sınırı belgelenmemiş; daha büyük vakada kalan satırlar çıkarılıp bildirilir
TIMEOUT = 180.0
# https://learn.microsoft.com/microsoft-365/copilot/extensibility/api/ai-services/chat: yedisi birden gerekir.
REQUIRED_SCOPES = frozenset(
    {
        "Sites.Read.All",
        "Mail.Read",
        "People.Read.All",
        "OnlineMeetingTranscript.Read.All",
        "Chat.Read",
        "ChannelMessage.Read.All",
        "ExternalItem.Read.All",
    }
)
_IDENTITY_SCOPES = {"openid", "profile", "email", "offline_access", "User.Read"}
TOKEN: ContextVar[str | None] = ContextVar("copilot_token", default=None)
REJECTED: ContextVar[bool] = ContextVar("copilot_rejected", default=False)  # Microsoft token'ı kabul etmedi

_ONLY_CASE = """Ek kurallar:
- Yalnız aşağıdaki case_data verisini kullan. E-posta, Teams, takvim, dosya, kişi ya da web araması yapma; \
bunlardan bilgi ekleme, kaynak gösterme.
- Yanıtın yalnız bu JSON şemasına uyan tek bir JSON nesnesi olsun; önüne ya da arkasına metin ekleme:
"""


def check_scopes(token: str) -> None:
    """Token, API'nin şart koştuğu okuma izinlerinden fazlasını taşımamalıdır."""
    try:
        claims = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError as e:
        raise PermissionRequiredError("COPILOT_SCOPE_UNVERIFIABLE", "Token kapsamı doğrulanamadı") from e
    scopes = set(str(claims.get("scp", "")).split())
    if claims.get("roles") or scopes - _IDENTITY_SCOPES - REQUIRED_SCOPES:
        raise PermissionRequiredError("COPILOT_SCOPE_TOO_BROAD", "Uygulamada gerekenden geniş yetki var")
    if REQUIRED_SCOPES - scopes:
        raise PermissionRequiredError("COPILOT_CONSENT_MISSING", "Copilot izinlerinin tamamı verilmemiş")


class CopilotProvider:
    name = "copilot"
    is_mock = False
    model = MODEL
    reads_work_data = True

    def __init__(self, token: str, timeout: float = TIMEOUT, transport: httpx.BaseTransport | None = None) -> None:
        self._http = httpx.Client(
            timeout=httpx.Timeout(timeout, connect=10),
            transport=transport,
            follow_redirects=False,
            headers={"Authorization": f"Bearer {token}"},
        )

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        try:
            r = self._http.post(ENDPOINT + path, json=body)
        except httpx.TimeoutException as e:
            raise RetryableError("AI_TIMEOUT", "Copilot zamanında yanıt vermedi") from e
        except httpx.TransportError as e:
            raise RetryableError("AI_NETWORK", "Copilot'a ulaşılamadı") from e
        if r.status_code == 401:
            REJECTED.set(True)
            raise ProcessingError("COPILOT_SIGNIN", "Microsoft oturumu yenilenmeli")
        if r.status_code in (402, 403):
            raise ProcessingError("COPILOT_FORBIDDEN", "Copilot lisansı ya da izni eksik")
        if r.status_code == 429:
            ra = r.headers.get("retry-after", "")
            raise RetryableError("AI_RATE_LIMIT", "AI istek sınırı", retry_after=float(ra) if ra.isdigit() else None)
        if r.status_code >= 500:
            raise RetryableError("AI_SERVER", "Copilot sunucu hatası")
        if r.status_code not in (200, 201):
            raise ProcessingError("AI_REQUEST", "Copilot isteği reddetti")
        try:
            data = r.json()
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise ProcessingError("AI_REQUEST", "Copilot yanıtı okunamadı")
        return data

    def healthcheck(self) -> dict[str, Any]:
        return {"ok": True, "detail": "Yalnız oturumla denenebilir"}

    def analyze(self, masked_case: dict[str, Any], schema: dict[str, Any]) -> ProviderResult:
        cid = self._post("/conversations", {}).get("id")
        if not isinstance(cid, str) or not cid:
            raise ProcessingError("AI_REQUEST", "Copilot görüşmesi açılamadı")
        prompt = "\n\n".join(
            [SYSTEM_PROMPT, _ONLY_CASE + json.dumps(schema, ensure_ascii=False), user_message(masked_case)]
        )
        data = self._post(
            f"/conversations/{quote(cid, safe='')}/chat",
            {
                "message": {"text": prompt},
                "locationHint": {"timeZone": "Europe/Istanbul"},
                "contextualResources": {"webContext": {"isWebEnabled": False}},
            },
        )
        messages = [m for m in data.get("messages") or [] if isinstance(m, dict)]
        # İlk ileti gönderdiğimiz metnin yankısıdır.
        if len(messages) < 2:
            return ProviderResult(None, MODEL)
        for a in (a for m in messages[1:] for a in m.get("attributions") or []):
            if a.get("attributionType") == "citation" or a.get("attributionSource") == "grounding":
                raise ProcessingError("COPILOT_OUTSIDE_SOURCE", "Copilot vaka dışındaki bir kaynağa dayandı")
        return ProviderResult(extract_json(str(messages[-1].get("text") or "")), MODEL)


def extract_json(text: str) -> Any:
    """Metindeki ilk geçerli JSON nesnesi (Copilot yanıtı kod bloğuna koyabilir ya da tekrarlayabilir); yoksa None."""
    dec, i = json.JSONDecoder(), text.find("{")
    while i >= 0:
        try:
            return dec.raw_decode(text, i)[0]
        except ValueError:
            i = text.find("{", i + 1)
    return None
