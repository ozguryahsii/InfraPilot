from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol


@dataclass(frozen=True)
class RemoteItem:
    item_id: str
    etag: str
    name: str
    size: int | None
    modified_at: datetime | None = None


@dataclass
class TestResult:
    health: str  # not_configured | permission_required | connected | error
    detail: str
    checks: list[dict[str, Any]] = field(default_factory=list)


class CloudSource(Protocol):
    """Salt okunur bulut kaynağı. Yazma/silme işlemi arayüzde bilerek yoktur."""

    def list_items(self) -> Iterable[RemoteItem]: ...
    def read(self, item_id: str, max_bytes: int) -> bytes: ...
    def test(self) -> TestResult: ...
