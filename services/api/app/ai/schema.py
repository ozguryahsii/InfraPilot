"""Model çıktısı sözleşmesi ve kanıt doğrulaması."""

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.security.masking import IPV4_RE

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNKNOWN"]


class AnalysisOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary_tr: str = Field(min_length=1)
    source_severity: Severity
    ai_assessment: Literal["likely_malicious", "suspicious", "likely_benign", "needs_review"]
    confidence: Literal["low", "medium", "high"]
    evidence_ids: list[str]
    observations: list[str]
    hypotheses: list[str]
    unknowns: list[str]
    recommended_checks: list[str]
    similar_case_ids: list[str]
    draft_reply_tr: str


JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": list(AnalysisOutput.model_fields),
    "properties": {
        "summary_tr": {"type": "string"},
        "source_severity": {
            "type": "string",
            "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNKNOWN"],
        },
        "ai_assessment": {
            "type": "string",
            "enum": ["likely_malicious", "suspicious", "likely_benign", "needs_review"],
        },
        "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
        **{
            k: {"type": "array", "items": {"type": "string"}}
            for k in (
                "evidence_ids",
                "observations",
                "hypotheses",
                "unknowns",
                "recommended_checks",
                "similar_case_ids",
            )
        },
        "draft_reply_tr": {"type": "string"},
    },
}

# Uydurulması zararlı olan göstergeler: çıktıda geçen her biri girdide de geçmelidir.
_INDICATORS = [
    re.compile(r"(?i)\bCVE-\d{4}-\d{4,7}\b"),
    IPV4_RE,
    re.compile(r"(?i)\b[0-9a-f]{32,64}\b"),
    re.compile(r"\b(?:USER|EMAIL|HOST|INT_IP|PUB_IP|EXT_DOMAIN|FILE_HASH|AD|ORG|CUSTOMER)_\d{3,}\b"),
    re.compile(r"\bE-\d{3,}\b"),
    re.compile(r"(?i)\bKB\d{6,8}\b"),
    re.compile(r"(?i)\bhttps?://[^\s\"'<>)]+"),
]


def validate_output(raw: Any, body: dict[str, Any], serialized: str) -> tuple[AnalysisOutput | None, list[str]]:
    try:
        out = AnalysisOutput.model_validate(raw)
    except ValidationError as e:
        # Hata girdisi değil yalnız alan yolu ve tür raporlanır.
        return None, sorted({f"schema:{'.'.join(map(str, x['loc']))}:{x['type']}" for x in e.errors()})
    problems: list[str] = []
    known = {e["id"] for e in body["evidence"]}
    if not out.evidence_ids:
        problems.append("evidence:none_cited")
    problems += [f"evidence:unknown:{i[:20]}" for i in out.evidence_ids if i not in known]
    cases = {c["case_id"] for c in body["similar_cases"]}
    problems += [f"similar_case:unknown:{i[:20]}" for i in out.similar_case_ids if i not in cases]
    if out.source_severity != body["case"]["source_severity"]:
        problems.append("severity:changed")
    low = serialized.lower()
    text = "\n".join(
        [out.summary_tr, out.draft_reply_tr, *out.observations, *out.hypotheses, *out.unknowns, *out.recommended_checks]
    )
    for rx in _INDICATORS:
        problems += [
            f"indicator:not_in_evidence:{m[:40]}"
            for m in sorted(set(rx.findall(text)))
            if m.lower() not in low and m.replace(".", "") not in low
        ]
    return (None if problems else out), problems
