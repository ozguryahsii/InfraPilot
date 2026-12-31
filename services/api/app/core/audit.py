import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.core.models import AuditEvent


def record(
    db: Session,
    action: str,
    *,
    org_id: uuid.UUID | None,
    actor: str = "system",
    actor_id: uuid.UUID | None = None,
    object_type: str | None = None,
    object_id: Any = None,
    **detail: Any,
) -> None:
    """Denetim kaydı ekler. detail yalnız kod, sayı ve maskeli değer taşımalıdır."""
    db.add(
        AuditEvent(
            organization_id=org_id,
            actor=actor,
            actor_id=actor_id,
            action=action,
            object_type=object_type,
            object_id=str(object_id) if object_id is not None else None,
            detail=detail,
        )
    )
