from dataclasses import dataclass
from typing import Any, Protocol


@dataclass
class ProviderResult:
    raw: Any
    model: str
    input_tokens: int | None = None
    output_tokens: int | None = None
    cost_usd: float | None = None


class AIProvider(Protocol):
    name: str
    model: str
    is_mock: bool

    def analyze(self, masked_case: dict[str, Any], schema: dict[str, Any]) -> ProviderResult: ...
    def healthcheck(self) -> dict[str, Any]: ...
