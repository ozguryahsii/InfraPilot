"""Kayıt tamamlanmadan "kaydedildi" yanıtı gönderilmez; ekran hemen ardından eski veriyi okumaz."""

from collections.abc import Iterator

from fastapi.dependencies.models import Dependant
from sqlalchemy.orm import Session

from app.core.db import get_db


def walk(d: Dependant) -> Iterator[Dependant]:
    yield d
    for x in d.dependencies:
        yield from walk(x)


def test_commit_happens_before_the_response(incident, org, monkeypatch):
    from app.main import app

    order: list[str] = []
    real = Session.commit
    monkeypatch.setattr(Session, "commit", lambda s: (real(s), order.append("commit"))[0])

    async def spy(scope, receive, send):  # noqa: ANN001, ANN202
        async def out(m):  # noqa: ANN001, ANN202
            order.append(m["type"])
            await send(m)

        await app(scope, receive, out)

    c = org.client("analyst")
    monkeypatch.setattr(c._transport, "app", spy)
    order.clear()
    r = c.post(f"/api/v1/soc/incidents/{incident['id']}/workflow", json={"status": "reviewing"})
    assert r.status_code < 300
    assert order.index("commit") < order.index("http.response.start")


def test_every_endpoint_commits_first():
    from app.main import app

    def dependants(routes):  # noqa: ANN001, ANN202
        for r in routes:
            if getattr(r, "dependant", None):
                yield r.dependant
            yield from dependants(getattr(r, "routes", None) or [])

    found = [d for root in dependants(app.routes) for d in walk(root) if d.call is get_db]
    assert found and all(d.scope == "function" for d in found)
