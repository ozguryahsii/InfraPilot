"""Yetki: her uç nokta oturum ister, roller sınırlıdır, kurumlar birbirini göremez."""

import re
import uuid

import pytest
from conftest import BODY, eml
from fastapi.routing import APIRoute

S = "/api/v1/soc"


def _routes():
    from app.main import app

    def walk(rs, prefix=""):  # noqa: ANN001
        for r in rs:
            if isinstance(r, APIRoute):
                yield r
            elif hasattr(r, "routes"):
                yield from walk(r.routes)

    paths = app.openapi()["paths"]
    for path, ops in paths.items():
        for method in ops:
            yield method.upper(), path


PUBLIC = {
    "/api/health",
    "/api/v1/auth/config",
    "/api/v1/auth/demo-login",
    "/api/v1/auth/oidc/login",
    "/api/v1/auth/oidc/callback",
}


def test_every_endpoint_requires_a_session():
    from fastapi.testclient import TestClient

    from app.main import app

    c = TestClient(app)
    n = 0
    for method, path in _routes():
        if path in PUBLIC:
            continue
        r = c.request(method, re.sub(r"\{\w+\}", str(uuid.uuid4()), path), json={})
        assert r.status_code == 401, (method, path, r.status_code)
        n += 1
    assert n > 25


REVIEW = {"verdict": "false_positive", "rationale": "Doğrulandı, beklenen işlem.", "evidence_refs": ["E-001"]}


@pytest.mark.parametrize(
    ("role", "method", "path", "body"),
    [
        ("viewer", "POST", "/soc/incidents/{id}/reviews", REVIEW),
        ("viewer", "POST", "/soc/incidents/{id}/workflow", {"status": "reviewing"}),
        ("viewer", "POST", "/soc/incidents/{id}/notes", {"body": "x"}),
        ("viewer", "POST", "/soc/incidents/{id}/analyses", {}),
        ("viewer", "POST", "/soc/incidents/{id}/raw", {"reason": "merak ettim biraz"}),
        ("viewer", "GET", "/soc/incidents/{id}/egress-preview", None),
        ("viewer", "GET", "/soc/incidents/export", None),
        ("viewer", "PATCH", "/soc/sources/{src}", {"enabled": False}),
        ("viewer", "POST", "/soc/sources/{src}/sync", {}),
        ("viewer", "PUT", "/masking/policy", {}),
        ("viewer", "PUT", "/ai/providers/mock", {"activate": True}),
        ("viewer", "GET", "/users", None),
        ("viewer", "GET", "/audit", None),
        ("viewer", "GET", "/soc/jobs", None),
        ("analyst", "PUT", "/masking/policy", {}),
        ("analyst", "PUT", "/ai/providers/mock", {"activate": True}),
        ("analyst", "PATCH", "/soc/sources/{src}", {"enabled": False}),
        ("analyst", "GET", "/users", None),
        ("analyst", "POST", "/soc/incidents/{id}/raw", {"reason": "merak ettim biraz"}),
        ("admin", "POST", "/soc/incidents/{id}/reviews", REVIEW),
        ("admin", "POST", "/soc/incidents/{id}/raw", {"reason": "merak ettim biraz"}),
    ],
)
def test_role_limits(org, incident, role, method, path, body):
    url = "/api/v1" + path.format(id=incident["id"], src=org.source_id)
    assert org.client(role).request(method, url, json=body).status_code == 403


def test_other_organisation_is_invisible(make_org, incident, org):
    b = make_org("b")
    c, admin = b.client("raw"), b.client("admin")
    assert c.get(f"{S}/incidents").json()["total"] == 0
    assert c.get(f"{S}/metrics").json()["total"] == 0
    i = f"{S}/incidents/{incident['id']}"
    for sub in ("", "/evidence", "/similar", "/audit", "/egress-preview"):
        assert c.get(i + sub).status_code == 404, sub
    assert c.post(i + "/reviews", json=REVIEW).status_code == 404
    assert c.post(i + "/raw", json={"reason": "başka kurumun verisi"}).status_code == 404
    assert c.post(i + "/notes", json={"body": "x"}).status_code == 404
    job = org.client("analyst").get(f"{S}/jobs").json()["items"][0]["id"]
    assert c.post(f"{S}/jobs/{job}/retry").status_code == 404
    assert c.post(f"{S}/sources/{org.source_id}/sync").status_code == 404
    assert admin.patch(f"{S}/sources/{org.source_id}", json={"enabled": False}).status_code == 404
    names = {u["name"] for u in admin.get("/api/v1/users").json()}
    assert names and all(n.startswith("b ") for n in names)
    assert all(x["actor"].startswith("b ") for x in admin.get("/api/v1/audit").json()["items"])


def test_knowledge_is_not_shared_between_organisations(make_org, org, incident):
    a = org.client("analyst")
    a.post(f"{S}/incidents/{incident['id']}/reviews", json=REVIEW)
    k = a.get(f"{S}/knowledge?status=suggested").json()["items"][0]["id"]
    assert a.post(f"{S}/knowledge/{k}", json={"action": "approve"}).status_code == 204
    b = make_org("b")
    b.put(eml(BODY.replace("07001", "07002")))
    b.sync()
    c = b.client("analyst")
    other = c.get(f"{S}/incidents").json()["items"][0]
    assert c.get(f"{S}/incidents/{other['id']}/similar").json() == []
    assert c.post(f"{S}/knowledge/{k}", json={"action": "revoke"}).status_code == 404


def test_csrf_and_origin(org, incident):
    c = org.client("analyst")
    url = f"{S}/incidents/{incident['id']}/notes"
    assert c.post(url, json={"body": "x"}, headers={"Origin": "https://kotu.example"}).status_code == 403
    assert c.post(url, json={"body": "x"}, headers={"X-CSRF-Token": "yanlis"}).status_code == 403
    assert c.post(url, json={"body": "x"}).status_code == 201


def test_logout_revokes_session(org):
    c = org.client("viewer")
    token = c.cookies["infrapilot_session"]
    assert c.post("/api/v1/auth/logout").status_code < 300
    c.cookies.set("infrapilot_session", token)
    assert c.get("/api/v1/auth/me").status_code == 401


def test_admin_cannot_change_own_role(org):
    c = org.client("admin")
    me = next(u for u in c.get("/api/v1/users").json() if u["is_self"])
    assert c.patch(f"/api/v1/users/{me['membership_id']}", json={"role": "analyst"}).status_code == 409


def test_unsafe_configuration_is_refused():
    from pydantic import ValidationError

    from app.core.config import Settings

    for kw in (
        {"app_env": "production", "auth_mode": "demo"},
        {"auth_mode": "demo", "allowed_hosts": "infrapilot.kurum.example"},
        {
            "app_env": "production",
            "auth_mode": "oidc",
            "oidc_tenant_id": "t",
            "oidc_client_id": "c",
            "cookie_secure": True,
            "public_origin": "https://x",
        },
    ):
        with pytest.raises(ValidationError):
            Settings(**({"allowed_hosts": "localhost"} | kw))


def test_app_role_cannot_rewrite_audit(org, incident):
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError

    from app.core.db import session_scope

    for sql in (
        "UPDATE audit_events SET actor='x'",
        "DELETE FROM audit_events",
        "DROP TABLE incidents",
        "DELETE FROM incidents",
    ):
        with pytest.raises(DBAPIError), session_scope() as db:
            db.execute(text(sql))


def test_stale_token_is_marked_so_the_page_can_recover(org):
    c = org.client("analyst")
    r = c.post("/api/v1/auth/logout", headers={"X-CSRF-Token": "eski"})
    assert r.status_code == 403 and r.json()["code"] == "CSRF"
    assert c.get("/api/v1/auth/me").status_code == 200
