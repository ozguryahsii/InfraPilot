"""Alım hattı: tekilleştirme, güncelleme, yeniden deneme, karantina ve kayıp iş olmaması."""

from datetime import timedelta

import pytest
from conftest import BODY, eml
from sqlalchemy import select, update

from app.core.db import session_scope
from app.core.errors import PermissionRequiredError, RetryableError
from app.core.models import IngestionJob, SourceItem, utcnow
from app.worker import queue
from app.worker.main import drain

S = "/api/v1/soc"


def items():
    with session_scope() as db:
        return {i.item_id: (i.state, i.error_code) for i in db.scalars(select(SourceItem))}


def make_due():
    with session_scope() as db:
        db.execute(update(IngestionJob).where(IngestionJob.state == "retry_wait").values(run_after=utcnow()))


def test_resync_is_idempotent(org, incident):
    org.sync()
    org.sync()
    c = org.client("analyst")
    assert c.get(f"{S}/incidents").json()["total"] == 1
    assert len(c.get(f"{S}/incidents/{incident['id']}").json()["analyses"]) == 1


def test_duplicate_file_and_duplicate_message(org, incident):
    same = next(iter(org.files.values()))[1]
    a = org.put(same)
    b1 = org.put(eml(BODY.replace("07001", "07005"), mid="m1"))
    org.sync()
    b2 = org.put(eml(BODY.replace("07001", "07005"), mid="m1") + b"\n")
    org.sync()
    st = items()
    assert st[a] == ("rejected", "DUPLICATE_CONTENT")
    assert st[b1][0] == "review_required" and st[b2] == ("rejected", "DUPLICATE_MESSAGE")
    assert org.client("viewer").get(f"{S}/incidents").json()["total"] == 2


def test_update_adds_version_keeps_tokens_and_reopens(org, incident):
    c = org.client("analyst")
    url = f"{S}/incidents/{incident['id']}"
    r = {"verdict": "false_positive", "rationale": "Beklenen işlem doğrulandı.", "evidence_refs": ["E-001"]}
    assert c.post(url + "/reviews", json=r).status_code == 201
    assert c.post(url + "/workflow", json={"status": "resolved"}).status_code == 200
    org.put(eml(BODY.replace("Yüksek", "Kritik") + "\nEk: SRV-TEST-01 ve SRV-TEST-99"))
    org.sync()
    d = c.get(url).json()
    assert (d["evidence_version"], d["source_severity"]) == (2, "CRITICAL")
    assert d["workflow_status"] != "resolved" and d["verdict_stale"] and d["unseen_update"]
    assert c.post(url + "/workflow", json={"status": "resolved"}).status_code == 422
    ev = c.get(url + "/evidence").json()
    assert {e["data"].get("host") for e in ev if e["kind"] == "fields"} == {"HOST_001"}
    assert len({e["ref"] for e in ev}) == len(ev)


def test_changed_file_is_processed_again(org, incident):
    name = next(iter(org.files))
    org.put(eml(BODY + "\nYeni bilgi eklendi."), item_id=name, etag="2")
    org.sync()
    assert org.client("viewer").get(f"{S}/incidents/{incident['id']}").json()["evidence_version"] == 2


def test_permission_loss_is_visible_and_recovers(org):
    org.put(eml(BODY))
    org.error = PermissionRequiredError("GRAPH_PERMISSION", "Bağlantı yetkisi bekleniyor")
    org.sync()
    c = org.client("analyst")
    src = c.get(f"{S}/sources").json()[0]
    assert src["health"] == "permission_required" and src["last_success_at"] is None
    org.error = None
    org.sync()
    assert c.get(f"{S}/sources").json()[0]["health"] == "connected"
    assert c.get(f"{S}/incidents").json()["total"] == 1


def test_transient_failure_is_retried_without_loss(org, monkeypatch):
    org.put(eml(BODY))
    real = org.read
    monkeypatch.setattr(org, "read", lambda *a: (_ for _ in ()).throw(RetryableError("GRAPH_THROTTLED", "sınır", 7)))
    org.sync()
    assert next(iter(items().values())) == ("retry_wait", "GRAPH_THROTTLED")
    assert org.client("viewer").get(f"{S}/incidents").json()["total"] == 0
    monkeypatch.setattr(org, "read", real)
    make_due()
    drain(org.settings)
    assert org.client("viewer").get(f"{S}/incidents").json()["total"] == 1


def test_exhausted_retries_fail_and_can_be_retried_by_hand(org, monkeypatch):
    org.put(eml(BODY))
    real = org.read
    monkeypatch.setattr(org, "read", lambda *a: (_ for _ in ()).throw(RetryableError("GRAPH_TIMEOUT", "zaman")))
    org.sync()
    for _ in range(6):
        make_due()
        drain(org.settings)
    c = org.client("analyst")
    bad = c.get(f"{S}/jobs?problem=true").json()["items"]
    assert [b["state"] for b in bad] == ["failed"]
    monkeypatch.setattr(org, "read", real)
    assert c.post(f"{S}/jobs/{bad[0]['id']}/retry").json()["queued"]
    drain(org.settings)
    assert c.get(f"{S}/incidents").json()["total"] == 1
    assert c.get(f"{S}/jobs?problem=true").json()["total"] == 0


def test_expired_lease_is_reclaimed_and_old_worker_cannot_finish(org):
    with session_scope() as db:
        queue.enqueue(db, org_id=org.id, kind="sync", dedupe_key="k", source_id=org.source_id)
    with session_scope() as db:
        first = queue.claim(db, "w1", 60)
        assert first and queue.claim(db, "w2", 60) is None
    with session_scope() as db:
        db.execute(update(IngestionJob).values(lease_until=utcnow() - timedelta(seconds=1)))
    with session_scope() as db:
        assert queue.claim(db, "w2", 60).id == first.id
    with session_scope() as db:
        assert not queue.finish(db, first.id, "w1", state="done")
        assert queue.finish(db, first.id, "w2", state="done")


def test_two_workers_never_take_the_same_job(org):
    with session_scope() as db:
        for k in "ab":
            queue.enqueue(db, org_id=org.id, kind="sync", dedupe_key=k, source_id=org.source_id)
        assert queue.enqueue(db, org_id=org.id, kind="sync", dedupe_key="a", source_id=org.source_id) is None
    with session_scope() as d1, session_scope() as d2:
        a, b = queue.claim(d1, "w1", 60), queue.claim(d2, "w2", 60)
        assert a and b and a.id != b.id


@pytest.mark.parametrize(
    ("data", "code"),
    [
        (b"\x00\x01bozuk", "NOT_EML"),
        (eml(BODY, sender="kotu@taklit.example"), "SENDER_NOT_ALLOWED"),
    ],
)
def test_bad_files_do_not_create_incidents(org, data, code):
    i = org.put(data)
    org.sync()
    state, err = items()[i]
    assert state in ("rejected", "quarantined") and err == code
    assert org.client("viewer").get(f"{S}/incidents").json()["total"] == 0


def test_list_filters_sort_and_pagination(org):
    for n, sev in enumerate(("Kritik", "Düşük", "Orta", "Yüksek", "Orta")):
        org.put(eml(BODY.replace("07001", f"0800{n}").replace("Yüksek", sev).replace("driver", f"driver{n}")))
    org.sync()
    c = org.client("viewer")
    get = lambda q: c.get(f"{S}/incidents?{q}").json()  # noqa: E731
    seen = [x["id"] for p in (1, 2, 3) for x in get(f"page={p}&page_size=2")["items"]]
    assert len(seen) == len(set(seen)) == 5
    order = [x["source_severity"] for x in get("sort=severity&order=desc")["items"]]
    assert order == ["CRITICAL", "HIGH", "MEDIUM", "MEDIUM", "LOW"]
    assert get("severity=MEDIUM&severity=LOW")["total"] == 3
    assert get("q=driver3")["total"] == 1 and get("q=%25")["total"] == 0
    assert get("verdict=pending")["total"] == 5 and get("verdict=true_positive")["total"] == 0
    assert get("from=2030-01-01T00:00:00Z")["total"] == 0
    m = c.get(f"{S}/metrics?from=2026-12-01T00:00:00Z&to=2026-12-31T00:00:00Z").json()
    assert m["total"] == 5 == sum(m["verdicts"].values()) == sum(sum(d["counts"].values()) for d in m["daily"])
    assert m["open_critical_high"] == 2 and m["avg_review_seconds"] is None


def test_csv_export_is_formula_safe():
    from app.modules.soc.routes import csv_safe

    assert [csv_safe(x) for x in ("=1+1", "@x", " -2", "ok", None)] == ["'=1+1", "'@x", "' -2", "ok", ""]
