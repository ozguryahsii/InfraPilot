"""Uygulama yapılandırması. Güvensiz birleşimler açılışta reddedilir (fail closed)."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEMO_PSEUDONYM_KEY = "demo-only-pseudonym-key-not-for-production"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore")

    app_env: Literal["demo", "test", "production"] = "demo"
    database_url: str = "postgresql+psycopg://infrapilot_app:app@localhost:5432/infrapilot"
    migration_database_url: str | None = None

    # Kimlik
    auth_mode: Literal["demo", "oidc"] = "demo"
    allowed_hosts: str = "localhost,127.0.0.1"
    public_origin: str = "http://localhost:8080"
    cookie_secure: bool = False
    session_ttl_minutes: int = 480
    oidc_tenant_id: str = ""
    oidc_client_id: str = ""
    oidc_client_secret_ref: str = "oidc_client_secret"

    # Takma adlaştırma anahtarı (HMAC). Üretimde secret store'dan gelmelidir.
    pseudonym_key: str = DEMO_PSEUDONYM_KEY
    secrets_dir: Path = Path("/run/secrets")

    # Dış AI: ortam anahtarı + DB onayı + host allowlist birlikte gerekir.
    external_ai_enabled: bool = False
    egress_allowed_hosts: str = ""
    ai_timeout_seconds: float = 90
    ai_max_output_tokens: int = 16000
    ai_max_input_chars: int = 60_000
    ai_requests_per_minute: int = 20

    # Microsoft Graph (yalnız sunucu yapılandırması; UI'dan değiştirilemez)
    graph_enabled: bool = False
    # application: sertifikalı uygulama kimliği, arka planda çalışır.
    # delegated: yalnız oturum açan kişinin yetkisiyle ve yalnız düğmeye basınca çalışır; sır gerekmez.
    graph_auth: Literal["application", "delegated"] = "application"
    graph_tenant_id: str = ""
    graph_client_id: str = ""
    graph_certificate_ref: str = "graph_certificate.pem"
    graph_certificate_thumbprint: str = ""
    graph_drive_id: str = ""
    graph_folder_id: str = ""
    graph_negative_test_item_id: str = ""
    graph_provider_name: str = "Managed SOC"
    graph_sender_allowlist: str = ""

    # Alım sınırları
    max_eml_bytes: int = 20 * 1024 * 1024
    max_csv_rows: int = 100_000
    max_attachments: int = 20
    max_text_chars: int = 200_000
    max_parse_seconds: float = 60
    sample_rows_per_attachment: int = 25
    job_max_attempts: int = 5
    job_lease_seconds: int = 600
    worker_idle_seconds: float = 2.0
    default_poll_seconds: int = Field(180, ge=120, le=3600)
    source_timezone: str = "Europe/Istanbul"

    @property
    def allowed_host_list(self) -> list[str]:
        return [h.strip().lower() for h in self.allowed_hosts.split(",") if h.strip()]

    @property
    def egress_hosts(self) -> set[str]:
        return {h.strip().lower() for h in self.egress_allowed_hosts.split(",") if h.strip()}

    @property
    def own_pseudonym_key(self) -> bool:
        """Gerçek veri, depodaki herkesin bildiği demo anahtarıyla işlenmez."""
        return self.app_env != "demo" or (self.pseudonym_key != DEMO_PSEUDONYM_KEY and len(self.pseudonym_key) >= 32)

    @property
    def graph_delegated(self) -> bool:
        return self.graph_enabled and self.graph_auth == "delegated"

    @property
    def is_demo(self) -> bool:
        return self.app_env in ("demo", "test")

    @model_validator(mode="after")
    def _reject_unsafe(self) -> "Settings":
        if self.auth_mode == "demo":
            if self.app_env == "production":
                raise ValueError("AUTH_MODE=demo üretimde kullanılamaz")
            if not set(self.allowed_host_list) <= {"localhost", "127.0.0.1", "testserver", "api", "web"}:
                raise ValueError("Demo auth yalnız localhost ile çalışır; ALLOWED_HOSTS genişletilemez")
        if self.app_env == "production":
            if self.pseudonym_key == DEMO_PSEUDONYM_KEY or len(self.pseudonym_key) < 32:
                raise ValueError("Üretimde en az 32 karakterlik gizli PSEUDONYM_KEY zorunludur")
            if not self.cookie_secure or not self.public_origin.startswith("https://"):
                raise ValueError("Üretimde COOKIE_SECURE=true ve https PUBLIC_ORIGIN zorunludur")
        if self.graph_enabled and not self.own_pseudonym_key:
            raise ValueError("OneDrive bağlantısı için kendi PSEUDONYM_KEY değerinizi girin (openssl rand -hex 32)")
        if self.auth_mode == "oidc" and not (self.oidc_tenant_id and self.oidc_client_id):
            raise ValueError("OIDC için OIDC_TENANT_ID ve OIDC_CLIENT_ID gerekir")
        return self

    def read_secret(self, ref: str) -> str | None:
        """Secret'ı ada göre okur. Yalnız SECRETS_DIR altındaki düz dosya adları kabul edilir."""
        if not ref or "/" in ref or "\\" in ref or ref.startswith("."):
            return None
        path = self.secrets_dir / ref
        try:
            return path.read_text(encoding="utf-8").strip() or None
        except OSError:
            return None


@lru_cache
def get_settings() -> Settings:
    return Settings()
