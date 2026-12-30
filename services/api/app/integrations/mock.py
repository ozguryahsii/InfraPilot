"""Sentetik kaynak: demo EML'lerini bellekte üretir. Ağ ya da kullanıcı dosyası kullanmaz."""

from collections.abc import Iterable
from datetime import datetime
from typing import Any

from app.core.errors import ProcessingError, RejectedError
from app.integrations.base import RemoteItem, TestResult


class MockSource:
    def __init__(self, config: dict[str, Any]) -> None:
        from app.demo.dataset import build_dataset

        self._items = {i.item_id: i for i in build_dataset(datetime.fromisoformat(config["anchor"]))}
        self._batches = set(config.get("batches", ["history", "recent"]))

    def list_items(self) -> Iterable[RemoteItem]:
        for i in self._items.values():
            if i.batch in self._batches:
                yield RemoteItem(i.item_id, i.etag, i.name, len(i.content))

    def read(self, item_id: str, max_bytes: int) -> bytes:
        item = self._items.get(item_id)
        if not item or item.batch not in self._batches:
            raise ProcessingError("ITEM_NOT_IN_FOLDER", "Öğe izinli klasörde değil")
        if len(item.content) > max_bytes:
            raise RejectedError("EML_TOO_LARGE", "Dosya boyutu sınırı aşıldı")
        return item.content

    def test(self) -> TestResult:
        return TestResult(
            "connected",
            "Sentetik kaynak hazır. Gerçek OneDrive bağlantısı değildir.",
            [{"name": "synthetic_source", "ok": True}],
        )
