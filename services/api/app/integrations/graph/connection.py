"""Ekrandan girilen OneDrive bağlantısı. Yalnız kimlikler tutulur; sır, parola ya da token burada saklanmaz."""

from app.core.config import Settings
from app.core.models import Source

FIELDS = ("tenant_id", "client_id", "drive_id", "folder_id", "outside_item_id")


def effective(src: Source, settings: Settings) -> Settings:
    """Sunucu ayarında Graph açıksa o geçerlidir; değilse ekrandaki bağlantı kullanıcı oturumuyla çalışır."""
    c = (src.config or {}).get("connection")
    if src.kind != "graph" or settings.graph_enabled or not c or not settings.own_pseudonym_key:
        return settings
    return settings.model_copy(
        update={
            "graph_enabled": True,
            "graph_auth": "delegated",
            "graph_tenant_id": c["tenant_id"],
            "graph_client_id": c["client_id"],
            "graph_drive_id": c["drive_id"],
            "graph_folder_id": c["folder_id"],
            "graph_negative_test_item_id": c.get("outside_item_id") or "",
        }
    )
