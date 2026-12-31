"""Alım ve analiz worker'ı. Her iş kendi işleminde çalışır; hata iş kaydına sabit kodla yazılır."""

import logging
import os
import signal
import socket
import threading
import uuid
from datetime import timedelta

from sqlalchemy import or_, select

from app.core import audit
from app.core.config import Settings, get_settings
from app.core.db import session_scope
from app.core.errors import PermissionRequiredError, ProcessingError, RetryableError
from app.core.logging import configure, event
from app.core.models import Incident, IngestionJob, Source, SourceItem, utcnow
from app.integrations.graph.connection import effective
from app.modules.soc.analysis import analyze_incident
from app.modules.soc.ingest import ingest_item, set_state, sync_source
from app.worker import queue

log = logging.getLogger("infrapilot.worker")


def schedule_polls(settings: Settings) -> None:
    now = utcnow()
    with session_scope() as db:
        for src in db.scalars(
            select(Source)
            .where(Source.enabled, or_(Source.next_poll_at.is_(None), Source.next_poll_at <= now))
            .with_for_update(skip_locked=True)
        ):
            eff = effective(src, settings)
            if src.kind == "graph" and not eff.graph_enabled:
                src.health, src.health_detail, src.next_poll_at = (
                    "not_configured",
                    None,
                    now + timedelta(seconds=src.poll_seconds),
                )
                continue
            if src.kind == "graph" and eff.graph_delegated:
                src.next_poll_at = now + timedelta(seconds=src.poll_seconds)
                continue  # yalnız kullanıcı oturumuyla, düğmeye basınca eşitlenir
            if src.kind == "mock" and src.config.get("release_on_sync"):
                src.next_poll_at = now + timedelta(seconds=src.poll_seconds)
                continue  # demo: bekleyen iletiler yalnız elle senkronda gelir
            queue.enqueue(
                db,
                org_id=src.organization_id,
                kind="sync",
                dedupe_key=f"sync:{src.id}",
                source_id=src.id,
                max_attempts=settings.job_max_attempts,
            )
            src.next_poll_at = now + timedelta(seconds=src.poll_seconds)


def run_once(
    settings: Settings,
    worker_id: str,
    only_source: uuid.UUID | None = None,
    copilot_org: uuid.UUID | None = None,
) -> bool:
    with session_scope() as db:
        job = queue.claim(
            db,
            worker_id,
            settings.job_lease_seconds,
            only_source=only_source,
            copilot_org=copilot_org,
            skip_graph=not only_source and (settings.graph_delegated or not settings.graph_enabled),
        )
        if not job:
            return False
        jid, kind, attempts, max_attempts = job.id, job.kind, job.attempts, job.max_attempts
    err: ProcessingError | None = None
    if attempts > max_attempts:
        err = ProcessingError("LEASE_EXPIRED", "İş tekrar tekrar yarıda kaldı")
    else:
        try:
            with session_scope() as db:
                _execute(db, db.get_one(IngestionJob, jid), settings)
                if not queue.finish(
                    db, jid, worker_id, state="done", finished_at=utcnow(), last_error=None, last_error_code=None
                ):
                    # Kira başka worker'a geçti: bu işin yazdıkları geri alınır.
                    db.rollback()
        except ProcessingError as e:
            err = e
        except Exception as e:
            log.exception("job_crashed")
            err = RetryableError("INTERNAL_ERROR", type(e).__name__)
    if err:
        _record_failure(jid, worker_id, err, attempts, max_attempts)
    event(log, "job_finished", kind=kind, job=jid, attempt=attempts, code=err.code if err else "ok")
    return True


def _execute(db, job: IngestionJob, settings: Settings) -> None:  # noqa: ANN001
    if job.kind == "sync":
        n = sync_source(db, db.get_one(Source, job.source_id, with_for_update=True), settings)
        job.payload = {"new_items": n}
    elif job.kind == "ingest":
        ingest_item(db, job.source_item_id, settings)
    else:
        analyze_incident(db, job.incident_id, settings, requested_by=job.requested_by, item_id=job.source_item_id)


def _record_failure(jid: uuid.UUID, worker_id: str, err: ProcessingError, attempts: int, max_attempts: int) -> None:
    retry = isinstance(err, RetryableError) and attempts < max_attempts
    with session_scope() as db:
        job = db.get_one(IngestionJob, jid, with_for_update=True)
        if job.worker_id != worker_id or job.state != "running":
            return
        job.last_error_code, job.last_error = err.code, err.message[:200]
        if retry:
            job.state = "retry_wait"
            job.run_after = utcnow() + timedelta(seconds=queue.backoff(attempts, err.retry_after))
        else:
            # Reddedilen/karantinaya alınan dosya için iş tamamlanmıştır; sonuç öğe durumunda görünür.
            job.state = "done" if err.state in ("rejected", "quarantined") else "failed"
            job.finished_at = utcnow()
        state = "retry_wait" if retry else ("failed" if err.state == "retry_wait" else err.state)
        if job.source_item_id and (item := db.get(SourceItem, job.source_item_id)):
            set_state(db, item, state, err.code)
        if job.kind == "analyze" and job.incident_id and (inc := db.get(Incident, job.incident_id)):
            inc.ai_status = "queued" if retry else "error"
        if job.kind == "sync" and (src := db.get(Source, job.source_id)):
            src.last_sync_at = utcnow()
            src.health = (
                "permission_required"
                if isinstance(err, PermissionRequiredError)
                else ("not_configured" if err.code == "GRAPH_NOT_CONFIGURED" else "error")
            )
            src.health_detail = err.message[:200]
        if not retry:
            audit.record(
                db,
                "job.failed" if job.state == "failed" else f"item.{state}",
                org_id=job.organization_id,
                object_type="job",
                object_id=job.id,
                kind=job.kind,
                code=err.code,
            )


def drain(settings: Settings, limit: int = 10_000) -> int:
    n = 0
    while n < limit and run_once(settings, "inline"):
        n += 1
    return n


def main() -> None:
    configure()
    settings = get_settings()
    wid = f"{socket.gethostname()}:{os.getpid()}"
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    event(log, "worker_started", worker=wid)
    while not stop.is_set():
        try:
            schedule_polls(settings)
            busy = run_once(settings, wid)
        except Exception:
            log.exception("worker_loop_error")
            busy = False
            stop.wait(5)
        if not busy:
            stop.wait(settings.worker_idle_seconds)
    event(log, "worker_stopped", worker=wid)


if __name__ == "__main__":
    main()
