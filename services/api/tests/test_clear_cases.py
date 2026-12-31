"""Vakaları temizleme: ayarlar kalır, örnek vakalar geri gelmez, onaysız silinmez."""

import pytest
from sqlalchemy import func, select

from app import cli
from app.core.db import session_scope
from app.core.models import AuditEvent, Incident, MaskPolicy, ProviderConfig, Source, User


@pytest.fixture(autouse=True)
def cfg(settings, monkeypatch):
    s = settings.model_copy(update={"app_env": "demo"})
    monkeypatch.setattr(cli, "get_settings", lambda: s)
    return s


def count(*models):
    with session_scope() as db:
        return [db.scalar(select(func.count()).select_from(m)) for m in models]


def test_refuses_without_yes(org, incident, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "e")
    with pytest.raises(SystemExit):
        cli.main(["clear-cases"])
    assert count(Incident) == [1]


def test_clears_cases_and_keeps_settings(org, incident, cfg, monkeypatch, capsys):
    from app.demo.seed import seed

    before = count(User, ProviderConfig, MaskPolicy)
    with session_scope() as db:
        db.add(Source(organization_id=org.id, kind="graph", name="OneDrive", provider="x", config={"folder_id": "F"}))
    monkeypatch.setattr("builtins.input", lambda _: "evet")
    cli.main(["clear-cases"])
    assert "1 vaka" in capsys.readouterr().out
    assert count(Incident) == [0] and count(User, ProviderConfig, MaskPolicy) == before
    with session_scope() as db:
        assert db.scalars(select(Source.kind)).all() == ["graph"]
        assert db.scalar(select(Source.config))["folder_id"] == "F"
        assert db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.action == "cases.cleared")) == 1
    assert seed(cfg) is False and count(Incident) == [0]  # yeniden başlatma demo verisini getirmez
    assert org.client("analyst").get("/api/v1/soc/incidents").json()["total"] == 0


def test_not_in_production(org, incident, cfg, monkeypatch):
    monkeypatch.setattr(cli, "get_settings", lambda: cfg.model_copy(update={"app_env": "production"}))
    with pytest.raises(SystemExit):
        cli.main(["clear-cases", "--yes"])
    assert count(Incident) == [1]
