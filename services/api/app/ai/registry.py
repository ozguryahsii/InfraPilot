from app.ai import copilot
from app.ai.anthropic_provider import DEFAULT_MODEL, AnthropicProvider
from app.ai.base import AIProvider
from app.ai.mock import MockProvider
from app.ai.openai_compatible import OpenAICompatibleProvider
from app.core.config import Settings
from app.core.errors import ProcessingError
from app.core.models import ProviderConfig
from app.security.egress import external_blockers

ANTHROPIC_ENDPOINT = "https://api.anthropic.com"
CATALOG = {
    "mock": {"available": True, "external": False, "default_model": MockProvider.model},
    "copilot": {"available": True, "external": True, "default_model": copilot.MODEL},
    "openai_compatible": {"available": True, "external": True, "default_model": ""},
    "anthropic": {"available": True, "external": True, "default_model": DEFAULT_MODEL},
    "openai": {"available": False, "external": True, "default_model": ""},
    "gemini": {"available": False, "external": True, "default_model": ""},
}


def endpoint_of(cfg: ProviderConfig) -> str:
    if cfg.provider == "copilot":
        return copilot.ENDPOINT
    return ANTHROPIC_ENDPOINT if cfg.provider == "anthropic" else (cfg.endpoint or "")


def blockers(cfg: ProviderConfig, settings: Settings, org_is_demo: bool) -> list[str]:
    if cfg.provider == "mock":
        return [] if settings.is_demo and org_is_demo else ["mock_only_in_demo"]
    if not CATALOG.get(cfg.provider, {}).get("available"):
        return ["provider_unavailable"]
    if cfg.provider == "copilot":
        ids = (cfg.options or {}).get("tenant_id") and (cfg.options or {}).get("client_id")
        return (
            external_blockers(cfg, copilot.ENDPOINT, settings, needs_secret=False)
            + ([] if ids else ["copilot_not_configured"])
            + ([] if settings.own_pseudonym_key else ["demo_pseudonym_key"])
        )
    return external_blockers(cfg, endpoint_of(cfg), settings) + ([] if cfg.model else ["model_missing"])


def build(cfg: ProviderConfig, settings: Settings, org_is_demo: bool) -> AIProvider:
    """Yalnız bütün onay koşulları sağlanırsa sağlayıcı üretir."""
    if b := blockers(cfg, settings, org_is_demo):
        raise ProcessingError("EGRESS_BLOCKED", ",".join(b))
    if cfg.provider == "mock":
        return MockProvider()
    if cfg.provider == "copilot":
        if not (token := copilot.TOKEN.get()):
            raise ProcessingError("COPILOT_SIGNIN", "Copilot yalnız oturum açan kullanıcıyla çalışır")
        return copilot.CopilotProvider(token)
    key = settings.read_secret(cfg.secret_ref or "") or ""
    if cfg.provider == "anthropic":
        return AnthropicProvider(cfg.model, key, settings.ai_timeout_seconds, settings.ai_max_output_tokens)
    return OpenAICompatibleProvider(
        endpoint_of(cfg), cfg.model, key, settings.ai_timeout_seconds, settings.ai_max_output_tokens
    )
