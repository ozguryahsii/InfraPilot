"""Testler gerçek PostgreSQL üzerinde ve uygulamanın kısıtlı rolüyle çalışır.

TEST_OWNER_URL sahibi olan role işaret etmelidir; ayrı bir infrapilot_test veritabanı her oturumda yeniden kurulur.
"""

import os
import uuid
from email.message import EmailMessage

import psycopg
import pytest

OWNER = os.environ.get("TEST_OWNER_URL", "postgresql://infrapilot:owner@localhost:55432/infrapilot")
BASE, _, _ = OWNER.rpartition("/")
HOST = BASE.split("@", 1)[1]
CANARY = "CanarySifre!4471"
os.environ.update(
    APP_ENV="test",
    AUTH_MODE="demo",
    PUBLIC_ORIGIN="http://testserver",
    ALLOWED_HOSTS="localhost,testserver",
    DATABASE_URL=f"postgresql+psycopg://infrapilot_app:app@{HOST}/infrapilot_test",
    MIGRATION_DATABASE_URL=BASE.replace("postgresql://", "postgresql+psycopg://") + "/infrapilot_test",
)


@pytest.fixture(scope="session", autouse=True)
def database():
    with psycopg.connect(OWNER, autocommit=True) as c:
        if not c.execute("SELECT 1 FROM pg_roles WHERE rolname='infrapilot_app'").fetchone():
            c.execute("CREATE ROLE infrapilot_app LOGIN PASSWORD 'app' NOSUPERUSER NOCREATEDB NOCREATEROLE")
        c.execute("DROP DATABASE IF EXISTS infrapilot_test WITH (FORCE)")
        c.execute("CREATE DATABASE infrapilot_test")
    from app.cli import migrate

    migrate()


@pytest.fixture(autouse=True)
def clean(database):
    from app.core.db import session_scope
    from app.core.ratelimit import login_limiter, write_limiter
    from app.demo.seed import ensure_roles

    with psycopg.connect(f"{BASE}/infrapilot_test", autocommit=True) as c:
        c.execute("TRUNCATE organizations, users, audit_events CASCADE")
    for lim in (login_limiter, write_limiter):
        for v in vars(lim).values():
            if hasattr(v, "clear"):
                v.clear()
    with session_scope() as db:
        ensure_roles(db)


@pytest.fixture
def settings(tmp_path):
    from app.core.config import get_settings

    return get_settings().model_copy(update={"secrets_dir": tmp_path})


SENDER = "soc@ornek-soc.example"


def eml(body: str, *, mid: str | None = None, sender: str = SENDER, subject: str = "SOC OLAY BİLDİRİMİ", files=()):  # noqa: ANN001
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = sender, "guvenlik@kurum.example", subject
    m["Date"], m["Message-ID"] = "Mon, 28 Dec 2026 10:00:00 +0300", f"<{mid or uuid.uuid4().hex}@ornek-soc.example>"
    m.set_content(body)
    for name, data in files:
        m.add_attachment(data, maintype="text", subtype="csv", filename=name)
    return m.as_bytes()


BODY = """Olay No: SOC-2026-07001
Önem Derecesi: Yüksek
Kural: Suspicious driver installation
Kaynak Sistem: EDR
Kullanıcı: KURUM\\ayse.deneme
Sunucu: SRV-TEST-01
Açıklama: ayse.deneme@kurum.example hesabı 10.1.2.3 üzerinden 203.0.113.9 adresine bağlandı."""


class Org:
    """Bir kurum, kullanıcıları ve bellekteki dosya kaynağı."""

    def __init__(self, slug: str, settings) -> None:  # noqa: ANN001
        from app.core.db import session_scope
        from app.core.models import MaskPolicy, Membership, Organization, ProviderConfig, Source, User

        self.settings, self.files, self.users, self.error = settings, {}, {}, None
        with session_scope() as db:
            o = Organization(slug=slug, name=f"Kurum {slug}", is_demo=True)
            db.add(o)
            db.flush()
            pol = {"internal_domains": ["kurum.example"], "organization_terms": ["Gizli Holding"], "canaries": [CANARY]}
            db.add(MaskPolicy(organization_id=o.id, version=1, settings=pol, is_active=True))
            db.add(ProviderConfig(organization_id=o.id, provider="mock", model="mock-deterministic-1", is_active=True))
            src = Source(
                organization_id=o.id,
                kind="mock",
                name="Test",
                provider="Örnek SOC",
                health="connected",
                poll_seconds=180,
                config={"sender_allowlist": [SENDER]},
            )
            db.add(src)
            for role, raw in (("viewer", False), ("analyst", False), ("admin", False), ("raw", True)):
                u = User(email=f"{role}@{slug}.invalid", display_name=f"{slug} {role}", is_demo=True)
                db.add(u)
                db.flush()
                db.add(Membership(organization_id=o.id, user_id=u.id, role="analyst" if raw else role, raw_access=raw))
                self.users[role] = str(u.id)
            db.flush()
            self.id, self.source_id = o.id, src.id

    # CloudSource arayüzü
    def list_items(self):
        from app.integrations.base import RemoteItem

        if self.error:
            raise self.error
        return [RemoteItem(k, v[0], f"{k}.eml", len(v[1])) for k, v in self.files.items()]

    def read(self, item_id: str, max_bytes: int) -> bytes:
        if self.error:
            raise self.error
        return self.files[item_id][1]

    def put(self, data: bytes, item_id: str | None = None, etag: str = "1") -> str:
        item_id = item_id or f"item-{uuid.uuid4().hex[:8]}"
        self.files[item_id] = (etag, data)
        return item_id

    def sync(self) -> None:
        from app.core.db import session_scope
        from app.worker import queue
        from app.worker.main import drain

        with session_scope() as db:
            queue.enqueue(
                db, org_id=self.id, kind="sync", dedupe_key=f"sync:{self.source_id}", source_id=self.source_id
            )
        drain(self.settings)

    def client(self, role: str):
        from fastapi.testclient import TestClient

        from app.core.config import get_settings
        from app.main import app

        app.dependency_overrides[get_settings] = lambda: self.settings
        c = TestClient(app, raise_server_exceptions=False)
        r = c.post("/api/v1/auth/demo-login", json={"user_id": self.users[role]})
        assert r.status_code == 200, r.text
        c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
        return c


@pytest.fixture
def make_org(settings, monkeypatch):
    from app.modules.soc import ingest, routes

    orgs: dict = {}

    def make(slug: str) -> Org:
        o = Org(slug, settings)
        orgs[o.source_id] = o
        return o

    for mod in (ingest, routes):
        monkeypatch.setattr(mod, "build_source", lambda src, s: orgs[src.id])
    return make


@pytest.fixture
def org(make_org):
    return make_org("a")


@pytest.fixture
def incident(org):
    """Tek bildirimden oluşan, analiz edilmiş vaka."""
    org.put(eml(BODY))
    org.sync()
    r = org.client("viewer").get("/api/v1/soc/incidents").json()
    assert r["total"] == 1
    return r["items"][0]
