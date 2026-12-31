"""Copilot (Graph beta Chat API): oturum, istek biçimi ve vaka dışı veriye karşı denetimler. Gerçek servise bağlanmaz."""

import json
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from conftest import BODY, eml
from sqlalchemy import select
from test_leakage import dump

from app.ai import copilot, registry
from app.core import copilot_auth
from app.core.db import session_scope
from app.core.errors import ProcessingError, RetryableError
from app.core.models import ProviderConfig, Source
from app.worker.main import run_once

S, C = "/api/v1/soc", "/api/v1/ai/copilot"
TENANT, CLIENT = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
SEVEN = " ".join(sorted(copilot.REQUIRED_SCOPES))
SIGNIN = copilot_auth.SIGNIN
real_http = copilot_auth.copilot_http


def enc(claims: dict) -> str:
    return jwt.encode(claims, "k" * 32, algorithm="HS256")


def until(ok):  # noqa: ANN001, ANN201
    for _ in range(100):
        if ok():
            return
        time.sleep(0.05)
    raise AssertionError("beklenen durum oluşmadı")


class Graph:
    """Belgelenen istek ve yanıt biçimini taklit eder."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.status, self.attributions, self.change, self.wrap = 200, [], {}, "```json\n%s\n```"

    def __call__(self, r: httpx.Request) -> httpx.Response:
        self.requests.append(r)
        if self.status != 200:
            return httpx.Response(self.status)
        if r.url.path == "/beta/copilot/conversations":
            return httpx.Response(201, json={"id": "c-1"})
        text = json.loads(r.content)["message"]["text"]
        case = json.loads(text.split("<case_data>\n")[1].split("\n</case_data>")[0])
        ans = {
            "summary_tr": "Sürücü yüklemesi görüldü (E-001).",
            "source_severity": case["case"]["source_severity"],
            "ai_assessment": "suspicious",
            "confidence": "medium",
            "evidence_ids": ["E-001"],
            "observations": ["Bildirim alanları incelendi (E-001)."],
            "hypotheses": [],
            "unknowns": [],
            "recommended_checks": ["Sürücü imzasını doğrulayın."],
            "similar_case_ids": [],
            "draft_reply_tr": "İnceleme sürüyor.",
        } | self.change
        answer = {"text": self.wrap % json.dumps(ans, ensure_ascii=False), "attributions": self.attributions}
        return httpx.Response(200, json={"id": "c-1", "messages": [{"text": text, "attributions": []}, answer]})


@pytest.fixture
def graph(monkeypatch):
    g = Graph()
    real = copilot.CopilotProvider.__init__
    monkeypatch.setattr(copilot.CopilotProvider, "__init__", lambda self, t: real(self, t, 5, httpx.MockTransport(g)))
    monkeypatch.setattr(copilot_auth, "IDLE_SECONDS", 0.05)
    yield g
    SIGNIN.forget_all()
    until(lambda: not copilot_auth._running)


@pytest.fixture
def org(make_org, settings, graph):
    settings.external_ai_enabled, settings.egress_allowed_hosts = True, copilot.HOST
    o = make_org("a")
    body = {
        "tenant_id": TENANT,
        "client_id": CLIENT,
        "egress_approved": True,
        "approval_note": "Sentetik veriyle deneme",
    }
    r = o.client("admin").put("/api/v1/ai/providers/copilot", json=body)
    assert r.status_code == 200 and r.json()["blockers"] == [], r.text
    assert o.client("admin").put("/api/v1/ai/providers/copilot", json={"activate": True}).status_code == 200
    return o


def signin(client, *, scp=f"openid profile User.Read {SEVEN}", tid=TENANT, nonce=None, back="/soc/incidents", ttl=3600):  # noqa: ANN001
    from app.main import app

    url = client.post(C + "/login", json={"back": back}).json()["url"]
    q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
    seen: list[dict] = []

    def token(r: httpx.Request) -> httpx.Response:
        seen.append({k: v[0] for k, v in parse_qs(r.content.decode()).items()})
        ident = {"nonce": nonce or q["nonce"], "aud": CLIENT, "tid": TENANT, "preferred_username": "ben@kurum.example"}
        out = {"id_token": enc(ident), "access_token": enc({"tid": tid, "scp": scp}), "expires_in": ttl}
        return httpx.Response(200, json=out | ({"refresh_token": "yenile-1"} if "offline" in q["scope"] else {}))

    app.dependency_overrides[real_http] = lambda: httpx.Client(transport=httpx.MockTransport(token))
    r = client.get(C + "/callback", params={"code": "x", "state": q["state"]}, follow_redirects=False)
    return r, q, seen


def first(org, client):  # noqa: ANN001
    org.put(eml(BODY))
    org.sync()
    return client.get(f"{S}/incidents").json()["items"][0]


def ask(client, iid):  # noqa: ANN001
    before = client.get(f"{S}/incidents/{iid}").json()["latest_analysis"]
    r = client.post(f"{S}/incidents/{iid}/analyses")
    assert r.status_code == 202 and r.json()["queued"], r.text
    out = {}

    def done() -> bool:
        out["a"] = client.get(f"{S}/incidents/{iid}").json()["latest_analysis"]
        return out["a"] and out["a"]["id"] != (before or {}).get("id")

    until(done)
    return out["a"]


def test_new_case_waits_for_the_button_and_signin(org, settings, graph):
    c = org.client("analyst")
    i = first(org, c)
    assert i["ai_status"] == "manual" and c.get(f"{S}/jobs?kind=analyze").json()["total"] == 0
    assert c.post(f"{S}/incidents/{i['id']}/analyses").status_code == 409
    assert not run_once(settings, "worker") and graph.requests == []


def test_signin_and_button(org, graph):
    c = org.client("analyst")
    i = first(org, c)
    r, q, seen = signin(c, back=f"/soc/incidents/{i['id']}")
    assert r.headers["location"] == f"/soc/incidents/{i['id']}?copilot=ok"
    assert {x.rsplit("/", 1)[-1] for x in q["scope"].split()} == {"openid", "profile", *copilot.REQUIRED_SCOPES}
    assert q["code_challenge_method"] == "S256" and "client_secret" not in seen[0]
    assert c.get(C).json() == {"active": True, "signed_in": True, "account": "ben@kurum.example"}
    assert org.client("analyst").get(C).json()["signed_in"] is False  # başka oturum bu token'ı kullanamaz

    a = ask(c, i["id"])
    assert a["status"] == "completed" and a["provider"] == "copilot"
    assert c.get(f"{S}/incidents").json()["items"][0]["ai_assessment"] == "suspicious"
    token = graph.requests[0].headers["authorization"].removeprefix("Bearer ")
    assert token.count(".") == 2 and token not in dump() and "ben@kurum.example" not in dump()
    c.post("/api/v1/auth/logout")
    assert SIGNIN.tokens == {}


def test_only_the_two_copilot_addresses_get_masked_data(org, graph):
    c = org.client("analyst")
    i = first(org, c)
    signin(c)
    ask(c, i["id"])
    assert [str(r.url) for r in graph.requests] == [
        "https://graph.microsoft.com/beta/copilot/conversations",
        "https://graph.microsoft.com/beta/copilot/conversations/c-1/chat",
    ]
    body = json.loads(graph.requests[1].content)
    assert body["contextualResources"] == {"webContext": {"isWebEnabled": False}}
    for raw in ("ayse.deneme", "SRV-TEST-01", "10.1.2.3", "203.0.113.9"):
        assert raw not in body["message"]["text"]


def test_long_case_is_cut_and_said_so(org, graph, monkeypatch):
    monkeypatch.setattr(copilot, "MAX_INPUT_CHARS", 1200)
    c = org.client("analyst")
    rows = "zaman,kullanici,olay\n" + "".join(f"2026-12-28T10:00:{n:02d},u{n},olay {n}\n" for n in range(25))
    org.put(eml(BODY, files=[("kayit.csv", rows.encode())]))
    org.sync()
    i = c.get(f"{S}/incidents").json()["items"][0]
    signin(c)
    a = ask(c, i["id"])
    assert a["omitted"]["rows"] > 0
    assert "EVIDENCE_OMITTED_FOR_BUDGET" in json.loads(graph.requests[1].content)["message"]["text"]


def test_answer_from_the_mailbox_is_rejected(org, graph):
    c = org.client("analyst")
    i = first(org, c)
    signin(c)
    graph.attributions = [{"attributionType": "citation", "seeMoreWebUrl": "https://outlook.office.com/x"}]
    a = ask(c, i["id"])
    assert a["status"] == "error" and a["problems"] == ["COPILOT_OUTSIDE_SOURCE"] and a["result"] is None
    graph.attributions, graph.change = [], {"summary_tr": "mehmet@baska-kurum.example da yazmış (E-001)."}
    a = ask(c, i["id"])
    assert a["status"] == "invalid" and "residual:email" in a["problems"] and a["result"] is None
    assert "baska-kurum" not in dump()


def test_unusable_answer_is_not_shown(org, graph):
    c = org.client("analyst")
    i = first(org, c)
    signin(c)
    graph.wrap = "Üzgünüm, yardımcı olamam. %.0s"
    assert ask(c, i["id"])["status"] == "invalid"


@pytest.mark.parametrize(
    ("status", "code", "signed_in"), [(401, "COPILOT_SIGNIN", False), (403, "COPILOT_FORBIDDEN", True)]
)
def test_refusals_are_recorded(org, graph, status, code, signed_in):
    c = org.client("analyst")
    i = first(org, c)
    signin(c)
    graph.status = status
    a = ask(c, i["id"])
    assert a["status"] == "error" and a["problems"] == [code]
    until(lambda: c.get(C).json()["signed_in"] is signed_in)


def test_temporary_failure_is_retried(org, graph, monkeypatch):
    from app.worker import queue

    monkeypatch.setattr(queue, "backoff", lambda *_: 0.1)
    c = org.client("analyst")
    i = first(org, c)
    signin(c)
    graph.status = 503
    c.post(f"{S}/incidents/{i['id']}/analyses")
    until(lambda: graph.requests)
    graph.status = 200
    until(lambda: c.get(f"{S}/incidents").json()["items"][0]["ai_status"] == "completed")


@pytest.mark.parametrize(
    ("kw", "result"),
    [
        ({"scp": f"{SEVEN} Mail.ReadWrite"}, "too_broad"),
        ({"scp": f"{SEVEN} Mail.Send"}, "too_broad"),
        ({"scp": "Mail.Read User.Read"}, "no_consent"),
        ({"tid": "33333333-3333-4333-8333-333333333333"}, "failed"),
        ({"nonce": "baska"}, "failed"),
    ],
)
def test_unexpected_token_is_refused(org, kw, result):
    c = org.client("analyst")
    r, _, _ = signin(c, **kw)
    assert r.headers["location"] == f"/soc/incidents?copilot={result}" and not c.get(C).json()["signed_in"]


def test_callback_is_bound_to_browser_and_single_use(org):
    c, other = org.client("analyst"), org.client("raw")
    r, q, _ = signin(c, back="https://kotu.example/")
    assert r.headers["location"] == "/soc/incidents?copilot=ok"
    again = {"code": "x", "state": q["state"]}
    assert c.get(C + "/callback", params=again, follow_redirects=False).status_code == 400
    state = parse_qs(urlsplit(c.post(C + "/login", json={}).json()["url"]).query)["state"][0]
    assert other.get(C + "/callback", params={"code": "x", "state": state}).status_code == 400
    assert org.client("viewer").post(C + "/login", json={}).status_code == 403


def test_automatic_mode_outlives_the_session(org, settings, graph, monkeypatch):
    with session_scope() as db:
        src = db.get_one(Source, org.source_id)
        src.config = {**src.config, "auto_analyze": True}
    sent: list[dict] = []

    def renew(r: httpx.Request) -> httpx.Response:
        sent.append({k: v[0] for k, v in parse_qs(r.content.decode()).items()})
        return httpx.Response(200, json={"access_token": enc({"tid": TENANT, "scp": SEVEN}), "expires_in": 3600})

    monkeypatch.setattr(copilot_auth, "copilot_http", lambda: httpx.Client(transport=httpx.MockTransport(renew)))
    c = org.client("analyst")
    _, q, _ = signin(c, ttl=30)  # süresi hemen dolmuş sayılır
    assert "offline_access" in q["scope"].split()
    c.post("/api/v1/auth/logout")
    c = org.client("analyst")
    org.put(eml(BODY))
    org.sync()  # worker işi görür ama almaz
    until(lambda: c.get(f"{S}/incidents").json()["items"][0]["ai_status"] == "completed")
    assert sent[0]["grant_type"] == "refresh_token" and "yenile-1" not in dump()
    c.post(C + "/logout")
    until(lambda: not copilot_auth._running)
    n = len(graph.requests)
    org.put(eml(BODY.replace("07001", "07002")))
    org.sync()
    assert not run_once(settings, "worker") and len(graph.requests) == n


def test_changed_registration_drops_the_connection(org):
    c, admin = org.client("analyst"), org.client("admin")
    signin(c)
    r = admin.put("/api/v1/ai/providers/copilot", json={"client_id": TENANT}).json()
    assert SIGNIN.tokens == {} and r["egress_approved"] is False
    assert CLIENT not in c.get("/api/v1/ai/providers").text and TENANT not in c.get("/api/v1/ai/providers").text
    assert admin.put("/api/v1/ai/providers/copilot", json={"client_id": "../x"}).status_code == 422


def test_needs_every_approval(org, settings):
    with session_scope() as db:
        cfg = db.scalar(select(ProviderConfig).where(ProviderConfig.provider == "copilot"))
        db.expunge(cfg)
    assert registry.blockers(cfg, settings, True) == []
    for miss in ({"external_ai_enabled": False}, {"egress_allowed_hosts": ""}, {"app_env": "demo"}):
        assert registry.blockers(cfg, settings.model_copy(update=miss), True)
    with pytest.raises(ProcessingError) as e:
        registry.build(cfg, settings, True)
    assert e.value.code == "COPILOT_SIGNIN"
    cfg.options = {}
    assert registry.blockers(cfg, settings, True) == ["copilot_not_configured"]


def test_reading_the_answer():
    assert copilot.extract_json('Tamam {şöyle}: {"a": 1}{"a": 1}') == {"a": 1}
    assert copilot.extract_json("yok") is None

    def slow(_: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("x")

    with pytest.raises(RetryableError):
        copilot.CopilotProvider("t", 1, httpx.MockTransport(slow)).analyze({}, {})
    with pytest.raises(ProcessingError):
        copilot.CopilotProvider("t", 1, httpx.MockTransport(lambda _: httpx.Response(200, text="<html>"))).analyze(
            {}, {}
        )
