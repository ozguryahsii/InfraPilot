"""Kurum içi (ör. vLLM, Ollama) OpenAI-uyumlu /chat/completions adaptörü."""

import json
from typing import Any

import httpx

from app.ai.base import ProviderResult
from app.ai.prompt import SYSTEM_PROMPT, user_message
from app.core.errors import ProcessingError, RetryableError


class OpenAICompatibleProvider:
    name = "openai_compatible"
    is_mock = False

    def __init__(
        self,
        endpoint: str,
        model: str,
        api_key: str,
        timeout: float,
        max_tokens: int,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.model, self._max = model, max_tokens
        self._http = httpx.Client(
            base_url=endpoint.rstrip("/") + "/",
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
            headers={"Authorization": f"Bearer {api_key}"},
        )

    def _send(self, method: str, path: str, **kw: Any) -> httpx.Response:
        try:
            r = self._http.request(method, path, **kw)
        except httpx.TimeoutException as e:
            raise RetryableError("AI_TIMEOUT", "AI sağlayıcısı zaman aşımı") from e
        except httpx.TransportError as e:
            raise RetryableError("AI_NETWORK", "AI sağlayıcısına ulaşılamadı") from e
        if r.status_code == 429:
            ra = r.headers.get("retry-after", "")
            raise RetryableError("AI_RATE_LIMIT", "AI istek sınırı", retry_after=float(ra) if ra.isdigit() else None)
        if r.status_code >= 500:
            raise RetryableError("AI_SERVER", "AI sağlayıcısı sunucu hatası")
        if r.status_code in (401, 403):
            raise ProcessingError("AI_AUTH", "AI kimlik bilgisi reddedildi")
        if r.status_code != 200:
            raise ProcessingError("AI_REQUEST", "AI isteği reddedildi")
        return r

    def healthcheck(self) -> dict[str, Any]:
        self._send("GET", "models")
        return {"ok": True, "detail": "Sağlayıcı yanıt verdi"}

    def analyze(self, masked_case: dict[str, Any], schema: dict[str, Any]) -> ProviderResult:
        r = self._send(
            "POST",
            "chat/completions",
            json={
                "model": self.model,
                "max_tokens": self._max,
                "temperature": 0,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_message(masked_case)},
                ],
                "response_format": {
                    "type": "json_schema",
                    "json_schema": {"name": "soc_analysis", "strict": True, "schema": schema},
                },
            },
        )
        try:
            data = r.json()
            choice = data["choices"][0]
            if choice.get("finish_reason") == "length":
                raise ProcessingError("AI_TRUNCATED", "AI yanıtı kesildi")
            raw = json.loads(choice["message"]["content"])
        except (KeyError, IndexError, TypeError, ValueError):
            raw = None  # şema doğrulaması 'invalid' olarak kaydeder
            data = {}
        usage = data.get("usage") or {}
        return ProviderResult(raw, self.model, usage.get("prompt_tokens"), usage.get("completion_tokens"))
