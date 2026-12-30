"""PostgreSQL iş kuyruğu: SKIP LOCKED ile tekil sahiplenme, kira süresi ve üstel bekleme."""

import random
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import or_, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.models import IngestionJob, utcnow


def enqueue(
    db: Session, *, org_id: uuid.UUID, kind: str, dedupe_key: str, max_attempts: int = 5, **cols: Any
) -> uuid.UUID | None:
    """Aynı anahtarla aktif iş varsa yeni kayıt açmaz (None döner)."""
    stmt = (
        insert(IngestionJob)
        .values(
            id=uuid.uuid4(),
            organization_id=org_id,
            kind=kind,
            dedupe_key=dedupe_key,
            max_attempts=max_attempts,
            state="queued",
            attempts=0,
            run_after=utcnow(),
            payload=cols.pop("payload", {}),
            created_at=utcnow(),
            **cols,
        )
        .on_conflict_do_nothing(
            index_elements=["dedupe_key"], index_where=text("state IN ('queued','retry_wait','running')")
        )
        .returning(IngestionJob.id)
    )
    return db.scalar(stmt)


def claim(db: Session, worker_id: str, lease_seconds: int) -> IngestionJob | None:
    now = utcnow()
    job = db.scalar(
        select(IngestionJob)
        .where(
            or_(
                IngestionJob.state.in_(("queued", "retry_wait")) & (IngestionJob.run_after <= now),
                (IngestionJob.state == "running") & (IngestionJob.lease_until < now),
            )
        )
        .order_by(IngestionJob.run_after, IngestionJob.created_at)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    if not job:
        return None
    job.state, job.worker_id = "running", worker_id
    job.attempts += 1
    job.lease_until = now + timedelta(seconds=lease_seconds)
    return job


def backoff(attempt: int, retry_after: float | None = None) -> float:
    if retry_after is not None:
        return min(retry_after, 3600)
    return min(15 * 2 ** (attempt - 1), 900) * random.uniform(0.8, 1.2)  # noqa: S311 - yalnız jitter


def finish(db: Session, job_id: uuid.UUID, worker_id: str, **values: Any) -> bool:
    """Yalnız işi hâlâ elinde tutan worker sonucu yazabilir."""
    res = db.execute(
        update(IngestionJob)
        .where(IngestionJob.id == job_id, IngestionJob.worker_id == worker_id, IngestionJob.state == "running")
        .values(**values)
    )
    return res.rowcount == 1
