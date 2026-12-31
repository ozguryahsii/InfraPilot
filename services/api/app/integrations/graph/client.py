"""Microsoft Graph salt okunur istemcisi.

* Yalnız sabitlenmiş drive ID + folder ID kullanılır; kök listeleme, özyineleme, yazma ve silme kodu yoktur.
* Token'daki roller tam olarak Files.SelectedOperations.Selected olmalıdır. Daha geniş rol görülürse bağlantı reddedilir.
* İçerik indirme iki davranışı da destekler: doğrudan 200 (yeni) ve ön yetkili adrese 302 (eski; Microsoft
  1 Nisan 2027'de kaldırıyor). Yönlendirmede Authorization başlığı başka host'a taşınmaz.
"""

import re
import time
from collections.abc import Callable, Iterable
from contextvars import ContextVar
from datetime import datetime
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
import jwt

from app.core.config import Settings
from app.core.errors import PermissionRequiredError, ProcessingError, RejectedError, RetryableError
from app.integrations.base import RemoteItem, TestResult

GRAPH = "https://graph.microsoft.com/v1.0"
REQUIRED_ROLE = "Files.SelectedOperations.Selected"
_DOWNLOAD_HOST = re.compile(
    r"(?i)^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:sharepoint\.com|svc\.ms|microsoftpersonalcontent\.com)$"
)
_ID = re.compile(r"^[A-Za-z0-9!_.\-]{3,300}$")
MAX_PAGES = 200
# Oturum açan kişinin token'ı; yalnız o isteği ya da eşitlemeyi yürüten iş parçacığında dolu olur.
DELEGATED_TOKEN: ContextVar[str | None] = ContextVar("graph_delegated_token", default=None)
# Entra'nın kimlik kapsamları ve kişinin kendi profili; dosya erişimi vermez.
_HARMLESS_SCOPES = {"openid", "profile", "email", "offline_access", "User.Read"}


def delegated_token() -> str:
    if not (t := DELEGATED_TOKEN.get()):
        raise PermissionRequiredError("GRAPH_SIGNIN", "OneDrive için Microsoft hesabınızla oturum açın")
    return t


def check_scopes(token: str) -> None:
    """Temsilci token yalnız seçili dosya kapsamını taşımalıdır."""
    try:
        claims = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError as e:
        raise PermissionRequiredError(
            "GRAPH_SCOPE_UNVERIFIABLE", "Token kapsamı doğrulanamadı; bağlantı reddedildi"
        ) from e
    scopes = set(str(claims.get("scp", "")).split())
    if claims.get("roles") or scopes - _HARMLESS_SCOPES - {REQUIRED_ROLE}:
        raise PermissionRequiredError(
            "GRAPH_SCOPE_TOO_BROAD", "Uygulamada izin verilenden geniş yetki var; bağlantı reddedildi"
        )
    if REQUIRED_ROLE not in scopes:
        raise PermissionRequiredError("GRAPH_CONSENT_MISSING", "Bağlantı yetkisi bekleniyor (onay yok)")


class MsalTokenProvider:
    def __init__(self, s: Settings) -> None:
        self._s = s
        self._app: Any = None

    def __call__(self) -> str:
        import msal

        if self._app is None:
            key = self._s.read_secret(self._s.graph_certificate_ref)
            if not key:
                raise PermissionRequiredError("GRAPH_CERTIFICATE_MISSING", "Sertifika secret store'da bulunamadı")
            self._app = msal.ConfidentialClientApplication(
                self._s.graph_client_id,
                authority=f"https://login.microsoftonline.com/{self._s.graph_tenant_id}",
                client_credential={"private_key": key, "thumbprint": self._s.graph_certificate_thumbprint},
            )
        res = self._app.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])
        if "access_token" not in res:
            raise PermissionRequiredError("GRAPH_TOKEN_DENIED", "Bağlantı yetkisi bekleniyor (token alınamadı)")
        return res["access_token"]


def granted_roles(token: str) -> set[str] | None:
    """Rolleri yalnız kendi yetkimizi daraltmak için okur; kimlik doğrulama amacıyla kullanılmaz."""
    try:
        claims = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError:
        return None
    roles = claims.get("roles")
    return set(roles) if isinstance(roles, list) else set()


class GraphSource:
    def __init__(
        self,
        s: Settings,
        token_provider: Callable[[], str] | None = None,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        for v in (s.graph_drive_id, s.graph_folder_id):
            if not _ID.match(v):
                raise ProcessingError("GRAPH_NOT_CONFIGURED", "Drive ID / Folder ID yapılandırılmadı")
        self._s, self._sleep = s, sleep
        self._delegated = s.graph_auth == "delegated"
        self._token = token_provider or (delegated_token if self._delegated else MsalTokenProvider(s))
        self._http = httpx.Client(transport=transport, timeout=httpx.Timeout(30, connect=10), follow_redirects=False)
        self._checked: str | None = None

    # --- yetki ---
    def _bearer(self) -> str:
        token = self._token()
        if self._delegated and token != self._checked:
            check_scopes(token)
            self._checked = token
        elif token != self._checked:
            roles = granted_roles(token)
            if roles is None:
                raise PermissionRequiredError(
                    "GRAPH_SCOPE_UNVERIFIABLE", "Token kapsamı doğrulanamadı; bağlantı reddedildi"
                )
            if roles - {REQUIRED_ROLE}:
                raise PermissionRequiredError(
                    "GRAPH_SCOPE_TOO_BROAD", "Uygulamada izin verilenden geniş yetki var; bağlantı reddedildi"
                )
            if REQUIRED_ROLE not in roles:
                raise PermissionRequiredError(
                    "GRAPH_CONSENT_MISSING", "Bağlantı yetkisi bekleniyor (admin consent yok)"
                )
            self._checked = token
        return token

    def _get(self, url: str) -> httpx.Response:
        for attempt in range(3):
            try:
                r = self._http.get(url, headers={"Authorization": f"Bearer {self._bearer()}"})
            except httpx.TimeoutException as e:
                if attempt == 2:
                    raise RetryableError("GRAPH_TIMEOUT", "Graph zaman aşımı") from e
                self._sleep(2**attempt)
                continue
            except httpx.TransportError as e:
                raise RetryableError("GRAPH_NETWORK", "Graph ağ hatası") from e
            if r.status_code in (429, 503, 504):
                wait = _retry_after(r)
                if attempt == 2 or wait > 30:
                    raise RetryableError("GRAPH_THROTTLED", "Graph istek sınırı", retry_after=wait)
                self._sleep(wait)
                continue
            self._raise(r)
            return r
        raise RetryableError("GRAPH_THROTTLED", "Graph istek sınırı")

    @staticmethod
    def _raise(r: httpx.Response) -> None:
        if r.status_code in (401, 403):
            raise PermissionRequiredError("GRAPH_PERMISSION", "Bağlantı yetkisi bekleniyor")
        if r.status_code == 404:
            raise ProcessingError("GRAPH_NOT_FOUND", "Öğe bulunamadı ya da erişim yok")
        if r.status_code >= 500:
            raise RetryableError("GRAPH_SERVER", "Graph sunucu hatası")
        if r.status_code >= 400:
            raise ProcessingError("GRAPH_REQUEST", "Graph isteği reddedildi")

    # --- okuma ---
    def list_items(self) -> Iterable[RemoteItem]:
        s = self._s
        url: str | None = (
            f"{GRAPH}/drives/{quote(s.graph_drive_id, safe='!')}/items/{quote(s.graph_folder_id, safe='!')}"
            "/children?$select=id,name,size,eTag,file,parentReference,lastModifiedDateTime&$top=200"
        )
        for _ in range(MAX_PAGES):
            if not url:
                return
            page = self._get(url).json()
            for it in page.get("value", []):
                parent = (it.get("parentReference") or {}).get("id")
                if "file" not in it or (parent and parent != s.graph_folder_id):
                    continue
                if not str(it.get("name", "")).lower().endswith(".eml") or not _ID.match(str(it.get("id", ""))):
                    continue
                mod = it.get("lastModifiedDateTime")
                yield RemoteItem(
                    it["id"],
                    str(it.get("eTag", "")),
                    str(it["name"])[:200],
                    it.get("size"),
                    datetime.fromisoformat(mod.replace("Z", "+00:00")) if mod else None,
                )
            url = page.get("@odata.nextLink")
            if url and (urlsplit(url).scheme, urlsplit(url).hostname) != ("https", "graph.microsoft.com"):
                raise ProcessingError("GRAPH_UNEXPECTED_HOST", "Beklenmeyen sayfalama adresi")
        if url:
            raise ProcessingError("GRAPH_TOO_MANY_PAGES", "Klasör listeleme sınırı aşıldı")

    def read(self, item_id: str, max_bytes: int) -> bytes:
        """Dosyayı belleğe akıtır. Çağıran, item_id'nin klasör listesinden geldiğini garanti eder; burada da doğrulanır."""
        if not _ID.match(item_id):
            raise ProcessingError("ITEM_ID_INVALID", "Geçersiz öğe kimliği")
        base = f"{GRAPH}/drives/{quote(self._s.graph_drive_id, safe='!')}/items/{quote(item_id, safe='!')}"
        meta = self._get(f"{base}?$select=id,size,parentReference").json()
        if (meta.get("parentReference") or {}).get("id") != self._s.graph_folder_id:
            raise ProcessingError("ITEM_NOT_IN_FOLDER", "Öğe izinli klasörde değil")
        if (meta.get("size") or 0) > max_bytes:
            raise RejectedError("EML_TOO_LARGE", "Dosya boyutu sınırı aşıldı")
        url, headers = f"{base}/content", {"Authorization": f"Bearer {self._bearer()}"}
        for _ in range(3):
            try:
                with self._http.stream("GET", url, headers=headers) as r:
                    if r.status_code in (301, 302, 307, 308):
                        target = urlsplit(r.headers.get("location", ""))
                        if target.scheme != "https" or not _DOWNLOAD_HOST.match(target.hostname or "") or target.port:
                            raise ProcessingError("GRAPH_UNEXPECTED_HOST", "Beklenmeyen indirme adresi")
                        url, headers = target.geturl(), {}  # yetki başlığı farklı host'a taşınmaz
                        continue
                    if r.status_code in (429, 503, 504):
                        raise RetryableError("GRAPH_THROTTLED", "Graph istek sınırı", retry_after=_retry_after(r))
                    self._raise(r)
                    return _read_capped(r, max_bytes)
            except httpx.TimeoutException as e:
                raise RetryableError("GRAPH_TIMEOUT", "İndirme zaman aşımı") from e
            except httpx.TransportError as e:
                raise RetryableError("GRAPH_NETWORK", "İndirme ağ hatası") from e
        raise ProcessingError("GRAPH_REDIRECT_LOOP", "Çok fazla yönlendirme")

    def test(self) -> TestResult:
        checks: list[dict[str, Any]] = []
        try:
            self._bearer()
            checks.append({"name": "scope_exact", "ok": True})
            next(iter(self.list_items()), None)
            checks.append({"name": "folder_read", "ok": True})
        except PermissionRequiredError as e:
            checks.append({"name": "permission", "ok": False, "code": e.code})
            return TestResult("permission_required", e.message, checks)
        except ProcessingError as e:
            checks.append({"name": "folder_read", "ok": False, "code": e.code})
            return TestResult("error", e.message, checks)
        neg = self._s.graph_negative_test_item_id
        if not neg:
            checks.append({"name": "outside_folder_denied", "ok": None, "code": "NOT_TESTED"})
            return TestResult("connected", "Klasör okunuyor. Negatif erişim testi yapılandırılmadı.", checks)
        if not _ID.match(neg):
            return TestResult("error", "Negatif test öğe kimliği geçersiz", checks)
        try:
            self._get(
                f"{GRAPH}/drives/{quote(self._s.graph_drive_id, safe='!')}/items/{quote(neg, safe='!')}?$select=id"
            )
        except ProcessingError as e:
            denied = e.code in ("GRAPH_PERMISSION", "GRAPH_NOT_FOUND")
            checks.append({"name": "outside_folder_denied", "ok": denied or None, "code": e.code})
            return TestResult(
                "connected" if denied else "error",
                "Klasör okunuyor; klasör dışı erişim reddedildi." if denied else e.message,
                checks,
            )
        checks.append({"name": "outside_folder_denied", "ok": False, "code": "ACCESS_TOO_BROAD"})
        return TestResult("error", "Güvenlik testi başarısız: izinli klasör dışındaki öğe okunabildi.", checks)


def _retry_after(r: httpx.Response) -> float:
    try:
        return max(1.0, min(float(r.headers.get("retry-after", "5")), 3600.0))
    except ValueError:
        return 5.0


def _read_capped(r: httpx.Response, max_bytes: int) -> bytes:
    buf = bytearray()
    started = time.monotonic()
    for chunk in r.iter_bytes(65536):
        buf += chunk
        if len(buf) > max_bytes:
            raise RejectedError("EML_TOO_LARGE", "Dosya boyutu sınırı aşıldı")
        if time.monotonic() - started > 120:
            raise RetryableError("GRAPH_TIMEOUT", "İndirme süresi aşıldı")
    return bytes(buf)
