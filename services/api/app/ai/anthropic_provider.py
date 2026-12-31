"""Anthropic Messages API adaptörü: tek çağrı, yapılandırılmış çıktı, araç erişimi yok.

Sunucu tarafı model yedeklemesi (fallbacks) bilerek kullanılmaz: kurum hangi modeli onayladıysa istek yalnız ona gider.
"""

import json
from typing import Any

import anthropic

from app.ai.base import ProviderResult
from app.ai.prompt import SYSTEM_PROMPT, user_message
from app.core.errors import ProcessingError, RetryableError

DEFAULT_MODEL = "claude-opus-5-6"
# USD / 1M token (girdi, çıktı). Aralık 2026 liste fiyatı; listede olmayan modelde maliyet boş bırakılır.
PRICES = {"claude-opus-5-6": (4.0, 20.0), "claude-opus-5-5": (4.0, 20.0), "claude-sonnet-5-6": (2.0, 10.0)}


class AnthropicProvider:
    name = "anthropic"
    is_mock = False

    def __init__(self, model: str, api_key: str, timeout: float, max_tokens: int, base_url: str | None = None) -> None:
        self.model, self._max = model, max_tokens
        self._client = anthropic.Anthropic(api_key=api_key, timeout=timeout, max_retries=1, base_url=base_url)

    def _call(self, fn: Any, **kw: Any) -> Any:
        try:
            return fn(**kw)
        except anthropic.APITimeoutError as e:
            raise RetryableError("AI_TIMEOUT", "AI sağlayıcısı zaman aşımı") from e
        except anthropic.APIConnectionError as e:
            raise RetryableError("AI_NETWORK", "AI sağlayıcısına ulaşılamadı") from e
        except anthropic.RateLimitError as e:
            ra = e.response.headers.get("retry-after", "")
            raise RetryableError(
                "AI_RATE_LIMIT", "AI istek sınırı", retry_after=float(ra) if ra.isdigit() else None
            ) from e
        except (anthropic.AuthenticationError, anthropic.PermissionDeniedError) as e:
            raise ProcessingError("AI_AUTH", "AI kimlik bilgisi reddedildi") from e
        except anthropic.APIStatusError as e:
            if e.status_code >= 500:
                raise RetryableError("AI_SERVER", "AI sağlayıcısı sunucu hatası") from e
            raise ProcessingError("AI_REQUEST", "AI isteği reddedildi") from e

    def healthcheck(self) -> dict[str, Any]:
        self._call(self._client.models.retrieve, model_id=self.model)
        return {"ok": True, "detail": "Sağlayıcı ve model erişilebilir"}

    def analyze(self, masked_case: dict[str, Any], schema: dict[str, Any]) -> ProviderResult:
        r = self._call(
            self._client.messages.create,
            model=self.model,
            max_tokens=self._max,
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_message(masked_case)}],
            output_config={"effort": "medium", "format": {"type": "json_schema", "schema": schema}},
        )
        if r.stop_reason == "refusal":
            raise ProcessingError("AI_REFUSED", "Model isteği güvenlik nedeniyle yanıtlamadı")
        if r.stop_reason == "max_tokens":
            raise ProcessingError("AI_TRUNCATED", "AI yanıtı kesildi")
        raw = None
        if r.stop_reason == "end_turn":
            try:
                raw = json.loads("".join(b.text for b in r.content if b.type == "text"))
            except ValueError:
                raw = None
        price = PRICES.get(self.model)
        cost = (r.usage.input_tokens * price[0] + r.usage.output_tokens * price[1]) / 1e6 if price else None
        return ProviderResult(raw, r.model, r.usage.input_tokens, r.usage.output_tokens, cost)
