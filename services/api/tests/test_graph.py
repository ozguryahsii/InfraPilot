"""Graph istemcisi sahte HTTP taşımasıyla sınanır. Gerçek tenant testi DEĞİLDİR."""

import httpx
import jwt
import pytest

from app.core.errors import PermissionRequiredError, ProcessingError, RejectedError, RetryableError
from app.integrations.graph.client import REQUIRED_ROLE, GraphSource


def token(*roles: str) -> str:
    return jwt.encode({"roles": list(roles)}, "x" * 32, algorithm="HS256")


class Graph:
    def __init__(self, settings, roles=(REQUIRED_ROLE,)) -> None:  # noqa: ANN001
        self.calls: list[httpx.Request] = []
        self.content = httpx.Response(200, content=b"From: a\n\nx")
        self.queue: list[httpx.Response] = []
        self.neg = httpx.Response(403)
        self.waits: list[float] = []
        s = settings.model_copy(
            update={"graph_drive_id": "b!DRIVE", "graph_folder_id": "FOLDER", "graph_negative_test_item_id": "OUTSIDE"}
        )
        self.src = GraphSource(s, lambda: token(*roles), httpx.MockTransport(self.handle), self.waits.append)

    def handle(self, r: httpx.Request) -> httpx.Response:
        self.calls.append(r)
        if self.queue:
            return self.queue.pop(0)
        if r.url.host == "x.sharepoint.com":
            return httpx.Response(200, content=b"From: a\n\nredirected")
        p = r.url.path
        if p.endswith("/content"):
            return self.content
        if p.endswith("/children"):
            f = {"file": {}, "eTag": "e", "size": 3, "parentReference": {"id": "FOLDER"}}
            if "skip" in str(r.url):
                return httpx.Response(200, json={"value": [f | {"id": "ITEM2", "name": "b.EML"}]})
            return httpx.Response(
                200,
                json={
                    "value": [
                        f | {"id": "ITEM1", "name": "a.eml"},
                        f | {"id": "XXX", "name": "a.docx"},
                        {"id": "SUB", "name": "alt.eml", "folder": {}},
                    ],
                    "@odata.nextLink": "https://graph.microsoft.com/v1.0/x/children?skip=1",
                },
            )
        if "OUTSIDE" in p:
            return self.neg
        return httpx.Response(200, json={"id": "ITEM1", "size": 3, "parentReference": {"id": "FOLDER"}})


@pytest.mark.parametrize(
    "extra",
    [
        "Files.Read.All",
        "Files.ReadWrite.All",
        "Sites.Read.All",
        "Sites.ReadWrite.All",
        "Mail.Read",
        "Mail.Send",
        "Sites.FullControl.All",
        "User.Read.All",
    ],
)
def test_broader_permission_is_refused_before_any_request(settings, extra):
    g = Graph(settings, (REQUIRED_ROLE, extra))
    with pytest.raises(PermissionRequiredError) as e:
        list(g.src.list_items())
    assert e.value.code == "GRAPH_SCOPE_TOO_BROAD" and g.calls == []


def test_missing_consent(settings):
    g = Graph(settings, ())
    assert g.src.test().health == "permission_required" and g.calls == []


def test_listing_pages_and_filters(settings):
    g = Graph(settings)
    assert [i.item_id for i in g.src.list_items()] == ["ITEM1", "ITEM2"]
    assert {c.method for c in g.calls} == {"GET"}
    assert all("/drives/b!DRIVE/items/FOLDER" in str(c.url).replace("%21", "!") for c in g.calls[:1])


def test_foreign_next_link_is_refused(settings):
    g = Graph(settings)
    g.queue = [httpx.Response(200, json={"value": [], "@odata.nextLink": "https://kotu.example/x"})]
    with pytest.raises(ProcessingError):
        list(g.src.list_items())
    assert len(g.calls) == 1


def test_download_direct_and_redirect_without_token(settings):
    g = Graph(settings)
    assert g.src.read("ITEM1", 100).endswith(b"x")
    g.content = httpx.Response(302, headers={"location": "https://x.sharepoint.com/d?tempauth=SIR"})
    assert g.src.read("ITEM1", 100).endswith(b"redirected")
    assert "authorization" not in g.calls[-1].headers


@pytest.mark.parametrize(
    "loc",
    [
        "https://kotu.example/x",
        "http://x.sharepoint.com/x",
        "https://x.sharepoint.com.kotu.example/",
        "https://169.254.169.254/",
    ],
)
def test_unexpected_redirect_is_refused(settings, loc):
    g = Graph(settings)
    g.content = httpx.Response(302, headers={"location": loc})
    n = len(g.calls)
    with pytest.raises(ProcessingError):
        g.src.read("ITEM1", 100)
    assert all(c.url.host == "graph.microsoft.com" for c in g.calls[n:])


def test_item_outside_folder_and_oversize(settings):
    g = Graph(settings)
    g.queue = [httpx.Response(200, json={"id": "Z", "parentReference": {"id": "OTHER"}})]
    with pytest.raises(ProcessingError) as e:
        g.src.read("ITEM9", 100)
    assert e.value.code == "ITEM_NOT_IN_FOLDER"
    g.content = httpx.Response(200, content=b"x" * 500)
    with pytest.raises(RejectedError):
        g.src.read("ITEM1", 100)


@pytest.mark.parametrize("code", [401, 403])
def test_auth_errors(settings, code):
    g = Graph(settings)
    g.queue = [httpx.Response(code)]
    with pytest.raises(PermissionRequiredError):
        list(g.src.list_items())


def test_429_waits_then_gives_up_with_retry_after(settings):
    g = Graph(settings)
    g.queue = [httpx.Response(429, headers={"retry-after": "2"})]
    assert list(g.src.list_items()) and g.waits == [2.0]
    g.queue = [httpx.Response(429, headers={"retry-after": "120"})]
    with pytest.raises(RetryableError) as e:
        list(g.src.list_items())
    assert e.value.retry_after == 120


def test_negative_access_check(settings):
    g = Graph(settings)
    assert g.src.test().health == "connected"
    g.neg = httpx.Response(200, json={"id": "OUTSIDE"})
    r = g.src.test()
    assert r.health == "error" and r.checks[-1]["code"] == "ACCESS_TOO_BROAD"
