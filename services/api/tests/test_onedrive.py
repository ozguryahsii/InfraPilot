"""OneDrive'ı kullanıcının oturumuyla okuma: oturum, kapsam ve düğmeyle çekme. Gerçek servise bağlanmaz."""

import time
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from conftest import BODY, SENDER, eml
from sqlalchemy import select
from test_leakage import dump

from app.core import onedrive_auth
from app.core.db import session_scope
from app.core.errors import PermissionRequiredError
from app.core.models import Source
from app.integrations.graph import client as graph
from app.modules.soc import ingest
from app.worker.main import run_once, schedule_polls

S, OD = "/api/v1/soc", "/api/v1/onedrive"
TENANT, CLIENT = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
SCOPE = graph.REQUIRED_ROLE
real_build = ingest.build_source
real_http = onedrive_auth.onedrive_http


@pytest.fixture
def org(make_org, settings, monkeypatch):
    settings.graph_enabled, settings.graph_auth = True, "delegated"
    settings.graph_tenant_id, settings.graph_client_id = TENANT, CLIENT
    settings.graph_drive_id, settings.graph_folder_id = "b!DRIVE", "FOLDER"
    settings.graph_sender_allowlist = SENDER
    onedrive_auth.SIGNIN.tokens.clear()
    onedrive_auth.SIGNIN.pending.clear()
    o = make_org("a")
    monkeypatch.setattr(ingest, "build_source", real_build)
    with session_scope() as db:
        g = Source(
            organization_id=o.id,
            kind="graph",
            name="OneDrive",
            provider="SOC",
            health="not_configured",
            poll_seconds=180,
        )
        db.add(g)
        db.flush()
        o.graph_id = g.id
    o.requests = []

    def handle(r: httpx.Request) -> httpx.Response:
        o.requests.append(r)
        if r.url.path.endswith("/content"):
            return httpx.Response(200, content=eml(BODY, mid="onedrive-1"))
        item = {"id": "ITEM1", "name": "a.eml", "file": {}, "eTag": "e", "size": 3, "parentReference": {"id": "FOLDER"}}
        return httpx.Response(200, json={"value": [item]} if r.url.path.endswith("/children") else item)

    real = graph.GraphSource.__init__
    monkeypatch.setattr(
        graph.GraphSource, "__init__", lambda self, s: real(self, s, transport=httpx.MockTransport(handle))
    )
    return o


def signin(client, *, scp=f"openid profile User.Read {SCOPE}", tid=TENANT, nonce=None, back="/soc/incidents", ttl=3600):  # noqa: ANN001
    from app.main import app

    url = client.post(OD + "/login", json={"back": back}).json()["url"]
    q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
    seen: list[dict] = []

    def token(r: httpx.Request) -> httpx.Response:
        seen.append({k: v[0] for k, v in parse_qs(r.content.decode()).items()})
        enc = lambda c: jwt.encode(c, "k" * 32, algorithm="HS256")  # noqa: E731
        ident = {"nonce": nonce or q["nonce"], "aud": CLIENT, "tid": TENANT, "preferred_username": "ben@kurum.example"}
        out = {"id_token": enc(ident), "access_token": enc({"tid": tid, "scp": scp, "n": len(seen)}), "expires_in": ttl}
        return httpx.Response(200, json=out | ({"refresh_token": "yenile-1"} if "offline" in q["scope"] else {}))

    app.dependency_overrides[real_http] = lambda: httpx.Client(transport=httpx.MockTransport(token))
    r = client.get(OD + "/callback", params={"code": "x", "state": q["state"]}, follow_redirects=False)
    return r, q, seen


def test_signin_asks_only_for_the_selected_folder(org):
    c = org.client("analyst")
    r, q, seen = signin(c)
    assert r.headers["location"] == "/soc/incidents?onedrive=ok"
    assert q["scope"] == f"openid profile https://graph.microsoft.com/{SCOPE}"
    assert q["code_challenge_method"] == "S256" and "client_secret" not in seen[0]
    assert q["redirect_uri"].endswith("/api/v1/onedrive/callback")
    assert c.get(OD).json() == {"delegated": True, "signed_in": True, "account": "ben@kurum.example"}
    assert org.client("analyst").get(OD).json()["signed_in"] is False
    token = next(iter(onedrive_auth.SIGNIN.tokens.values())).value
    assert token not in dump() and "ben@kurum.example" not in dump() and token not in c.get(OD).text
    c.post("/api/v1/auth/logout")
    assert onedrive_auth.SIGNIN.tokens == {}


@pytest.mark.parametrize(
    ("kw", "result"),
    [
        ({"scp": f"{SCOPE} Files.Read"}, "too_broad"),
        ({"scp": f"{SCOPE} Mail.Read"}, "too_broad"),
        ({"scp": "User.Read"}, "no_consent"),
        ({"tid": "33333333-3333-4333-8333-333333333333"}, "failed"),
        ({"nonce": "baska"}, "failed"),
    ],
)
def test_unexpected_token_is_refused(org, kw, result):
    c = org.client("analyst")
    r, _, _ = signin(c, **kw)
    assert r.headers["location"] == f"/soc/incidents?onedrive={result}" and not c.get(OD).json()["signed_in"]


def test_callback_is_bound_to_browser_and_single_use(org):
    c, other = org.client("analyst"), org.client("raw")
    r, q, _ = signin(c, back="https://kotu.example/")
    assert r.headers["location"] == "/soc/incidents?onedrive=ok"
    again = {"code": "x", "state": q["state"]}
    assert c.get(OD + "/callback", params=again, follow_redirects=False).status_code == 400
    state = parse_qs(urlsplit(c.post(OD + "/login", json={}).json()["url"]).query)["state"][0]
    assert other.get(OD + "/callback", params={"code": "x", "state": state}).status_code == 400
    assert org.client("viewer").post(OD + "/login", json={}).status_code == 403


def test_button_fetches_with_own_signin_and_worker_never_does(org, settings):
    c = org.client("analyst")
    url = f"{S}/sources/{org.graph_id}/sync"
    assert c.post(url).status_code == 409 and org.requests == []
    signin(c)
    assert c.post(url).json()["queued"]
    for _ in range(100):
        items = c.get(f"{S}/incidents").json()["items"]
        if items and not onedrive_auth._syncing:
            break
        time.sleep(0.05)
    assert len(items) == 1
    assert {r.method for r in org.requests} == {"GET"} and {r.url.host for r in org.requests} == {"graph.microsoft.com"}
    with session_scope() as db:
        assert db.scalar(select(Source.health).where(Source.id == org.graph_id)) == "connected"

    n = len(org.requests)
    from app.worker import queue

    with session_scope() as db:
        queue.enqueue(db, org_id=org.id, kind="sync", dedupe_key="x", source_id=org.graph_id)
    while run_once(settings, "worker"):
        pass
    assert len(org.requests) == n and c.get(f"{S}/jobs?kind=sync&state=queued").json()["total"] == 1


def test_connection_is_entered_on_screen(org, settings):
    """Sunucu ayarı boşken yönetici kimlikleri ekrandan girer; kalan akış aynıdır."""
    settings.graph_enabled, settings.graph_auth = False, "application"
    settings.graph_tenant_id = settings.graph_client_id = settings.graph_drive_id = settings.graph_folder_id = ""
    settings.graph_sender_allowlist = ""
    c, admin = org.client("analyst"), org.client("admin")
    url = f"{S}/sources/{org.graph_id}"
    body = {
        "tenant_id": TENANT,
        "client_id": CLIENT,
        "drive_id": "b!DRIVE",
        "folder_id": "FOLDER",
        "senders": [SENDER],
    }
    assert c.post(url + "/sync").status_code == 409 and c.get(OD).json()["delegated"] is False
    assert c.put(url + "/connection", json=body).status_code == 403
    for bad in ({"client_secret": "x"}, {"tenant_id": "../x"}, {"folder_id": "a/b"}, {"senders": []}):
        assert admin.put(url + "/connection", json=body | bad).status_code == 422
    r = admin.put(url + "/connection", json=body).json()
    assert r["own_signin"] and r["connection"]["client_id"] == CLIENT and r["health"] == "permission_required"
    assert CLIENT not in c.get(f"{S}/sources").text  # analist yalnız kısaltılmış kimlikleri görür

    _, q, _ = signin(c)
    assert q["client_id"] == CLIENT
    assert c.post(url + "/sync").status_code == 202
    for _ in range(100):
        if (n := c.get(f"{S}/incidents").json()["total"]) and not onedrive_auth._syncing:
            break
        time.sleep(0.05)
    assert n == 1
    schedule_polls(settings)
    with session_scope() as db:
        assert db.scalar(select(Source.health).where(Source.id == org.graph_id)) == "connected"
    admin.put(url + "/connection", json=body | {"folder_id": "BASKA"})
    assert onedrive_auth.SIGNIN.tokens == {}


@pytest.fixture
def screen(org, settings):
    """Bağlantısı ekrandan girilmiş kurum."""
    settings.graph_enabled = False
    body = {"tenant_id": TENANT, "client_id": CLIENT, "drive_id": "b!DRIVE", "folder_id": "FOLDER", "senders": [SENDER]}

    def save(**kw):  # noqa: ANN003, ANN202
        return org.client("admin").put(f"{S}/sources/{org.graph_id}/connection", json=body | kw).json()

    yield save
    onedrive_auth.SIGNIN.forget_all()
    until(lambda: not onedrive_auth._polling and not onedrive_auth._syncing)


def until(ok):  # noqa: ANN001, ANN201
    for _ in range(100):
        if ok():
            return
        time.sleep(0.05)
    raise AssertionError("beklenen durum oluşmadı")


def test_analysis_waits_for_the_button_unless_automatic(org, screen):
    screen()
    c = org.client("analyst")
    signin(c)
    c.post(f"{S}/sources/{org.graph_id}/sync")
    until(lambda: c.get(f"{S}/incidents").json()["total"] and not onedrive_auth._syncing)
    i = c.get(f"{S}/incidents").json()["items"][0]
    assert i["ai_status"] == "manual" and c.get(f"{S}/jobs?kind=analyze").json()["total"] == 0
    assert c.post(f"{S}/incidents/{i['id']}/analyses").json()["queued"]
    assert run_once(org.settings, "worker")
    assert c.get(f"{S}/incidents").json()["items"][0]["ai_status"] == "completed"


def test_interval_sync_outlives_the_session_and_stops_on_disconnect(org, screen, monkeypatch):
    assert screen(auto_sync=True, auto_analyze=True)["auto_sync"]
    c = org.client("analyst")
    sent: list[dict] = []

    def renew(r: httpx.Request) -> httpx.Response:
        sent.append({k: v[0] for k, v in parse_qs(r.content.decode()).items()})
        tok = jwt.encode({"tid": TENANT, "scp": SCOPE}, "k" * 32, algorithm="HS256")
        return httpx.Response(200, json={"access_token": tok, "refresh_token": "yenile-2", "expires_in": 3600})

    monkeypatch.setattr(onedrive_auth, "onedrive_http", lambda: httpx.Client(transport=httpx.MockTransport(renew)))
    _, q, seen = signin(c, ttl=30)  # süresi hemen dolmuş sayılır
    assert "offline_access" in q["scope"].split() and "offline_access" in seen[0]["scope"]
    c.post("/api/v1/auth/logout")
    c2 = org.client("analyst")
    until(lambda: c2.get(f"{S}/incidents").json()["total"] == 1)
    assert sent[0]["grant_type"] == "refresh_token" and "client_secret" not in sent[0]
    assert c2.get(OD).json()["signed_in"] and "yenile-" not in dump()
    assert c2.get(f"{S}/jobs?kind=analyze").json()["total"] == 1  # otomatik yorumlama açık
    c2.post(OD + "/logout")
    until(lambda: not onedrive_auth._polling)
    assert onedrive_auth.SIGNIN.tokens == {} and not c2.get(OD).json()["signed_in"]


def test_refused_or_widened_renewal_drops_the_connection(org, screen, monkeypatch):
    screen(auto_sync=True)
    c = org.client("analyst")
    wide = jwt.encode({"tid": TENANT, "scp": f"{SCOPE} Files.Read.All"}, "k" * 32, algorithm="HS256")
    answer = httpx.Response(200, json={"access_token": wide, "expires_in": 3600})
    monkeypatch.setattr(
        onedrive_auth, "onedrive_http", lambda: httpx.Client(transport=httpx.MockTransport(lambda _: answer))
    )
    signin(c, ttl=30)
    assert c.get(OD).json()["signed_in"] is False and onedrive_auth.SIGNIN.tokens == {}
    assert org.requests == []


def test_real_connection_refuses_the_public_demo_key(org, settings):
    settings.graph_enabled, settings.app_env = False, "demo"
    r = org.client("admin").put(
        f"{S}/sources/{org.graph_id}/connection",
        json={"tenant_id": TENANT, "client_id": CLIENT, "drive_id": "b!D", "folder_id": "FOL", "senders": [SENDER]},
    )
    assert r.status_code == 409 and "PSEUDONYM_KEY" in r.text


def test_no_token_outside_the_users_request(org):
    with pytest.raises(PermissionRequiredError) as e:
        graph.delegated_token()
    assert e.value.code == "GRAPH_SIGNIN"


def test_cleared_case_comes_back_with_todays_masking(org, settings, monkeypatch):
    """Maskeleme değişince: vakaları temizle, aynı dosyayı OneDrive'dan yeniden çek, gönderilecek veriye bak."""
    from app import cli

    body = "203.0.113.9 IP'sinin blacklist'e eklenmesi ve elif.ornek kullanıcısının parolasının resetlenmesi önerilir."
    raw = eml(body + "\nBildirim: q8Zr2Lk9Xw4Tn7Vb1Mc6Yp3Hd5Jf0Gs", mid="onedrive-2")
    monkeypatch.setattr(graph.GraphSource, "read", lambda self, item_id, cap: raw)
    monkeypatch.setattr(cli, "get_settings", lambda: settings.model_copy(update={"app_env": "demo"}))
    c = org.client("analyst")
    signin(c)

    def fetch():
        c.post(f"{S}/sources/{org.graph_id}/sync")
        for _ in range(100):
            items = c.get(f"{S}/incidents").json()["items"]
            if not onedrive_auth._syncing:
                return [i["id"] for i in items]
            time.sleep(0.05)

    first = fetch()
    assert len(first) == 1 and fetch() == first  # aynı dosya iki kez vaka olmaz
    cli.main(["clear-cases", "--yes"])
    assert c.get(f"{S}/incidents").json()["total"] == 0
    again = fetch()
    assert len(again) == 1 and again != first
    p = c.get(f"{S}/incidents/{again[0]}/egress-preview").json()
    assert "elif.ornek" not in str(p) and "q8Zr2Lk9" not in str(p) and "USER_001" in str(p)
    assert p["payload"] and not p["blocked_reasons"]
    assert "elif.ornek" not in dump()
