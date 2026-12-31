"""AI çıkış kapısı: son maskeleme, bağımsız kalıntı taraması ve onay denetimi. Şüphede gönderim yapılmaz."""

import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from app.core.config import Settings
from app.security.masking import (
    _ENTROPY,
    DEFAULT_POLICY,
    FILE_EXT,
    FQDN_RE,
    HASH_RE,
    IPV4_RE,
    IPV6_RE,
    SECRET_PATTERNS,
    TOKEN_RE,
    _is_entropic,
    _tckn_ok,
    _term_regex,
    is_internal_ip,
    looks_like_username,
    valid_ip,
)

# Kalıntı desenleri bilerek maskeleyicininkinden ayrı ve daha geniş yazıldı.
_RESIDUAL: list[tuple[str, re.Pattern[str]]] = [
    ("email", re.compile(r"(?i)[^\s\"@]+@[^\s\"@]+\.[a-z]{2,}")),
    ("obfuscated_email", re.compile(r"(?i)[\w.-]+\s*[\[(]\s*(?:at|et)\s*[\])]\s*[\w.-]+")),
    ("private_key", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")),
    (
        "credential",
        re.compile(
            r"(?i)(?:password|passwd|parola|şifre|secret|api[_-]?key|token)\s*[:=]\s*[\\\"']*(?!\[SECRET\])[^\s\"'\\,;}]{4,}"
        ),
    ),
    (
        "ad_account",
        re.compile(
            r"(?<![\w\\:])(?!AD_\d|HKLM|HKCU|HKCR|HKU|BUILTIN|AUTHORITY)[A-Z][A-Z0-9_-]{1,14}\\\\(?!USER_\d)[\w.$-]{2,}"
        ),
    ),
    ("url_query", re.compile(r"(?i)://[^\s\"]*\?(?!\[QUERY\])")),
]

_DOTTED = re.compile(r"(?<![\w@./$-])[^\W\d_][\w-]*(?:\.[^\W\d_][\w-]*){1,2}(?![\w@(-]|\.\w)")
_NAMED_USER = re.compile(
    r"(?i)(?<![\w.-])(?!(?:USER|EMAIL|HOST|AD|FIELD)_\d)(?=[a-z_-]{1,63}[._\d])[a-z][\w.-]{2,63}\s{1,3}(?:kullanıcısı|hesabı)"
)


@dataclass
class EgressPayload:
    body: dict[str, Any]
    serialized: str
    reasons: list[str]
    reveal: dict[str, str] = field(default_factory=dict, repr=False)  # yalnız bellekte; saklanmaz, loglanmaz

    def restore(self, obj: Any) -> Any:
        """Çıkış token'larını (genel IP vb.) yanıtta geri çevirir. İç varlık token'ları hiç çözülmez."""
        if isinstance(obj, str):
            return TOKEN_RE.sub(lambda m: self.reveal.get(m.group(0), m.group(0)), obj)
        if isinstance(obj, list):
            return [self.restore(x) for x in obj]
        if isinstance(obj, dict):
            return {k: self.restore(v) for k, v in obj.items()}
        return obj


def prepare(body: dict[str, Any], policy: dict[str, Any]) -> EgressPayload:
    policy = {**DEFAULT_POLICY, **policy}
    allow_ioc = bool(policy["allow_public_ioc_egress"])
    mapping: dict[tuple[str, str], str] = {}

    def tok(prefix: str, value: str) -> str:
        k = (prefix, value.lower())
        if k not in mapping:
            mapping[k] = f"{prefix}_{sum(p == prefix for p, _ in mapping) + 1:03d}"
        return mapping[k]

    reveal: dict[str, str] = {}

    def remember(prefix: str, value: str) -> str:
        t = tok(prefix, value)
        reveal.setdefault(t, value)
        return t

    def mask_str(s: str) -> str:
        # Anahtara benzeyen değer AI'ya gerekmez: gönderimi durdurmak yerine burada kapatılır.
        s = _ENTROPY.sub(lambda m: "[SECRET]" if _is_entropic(m.group(0)) else m.group(0), s)
        if allow_ioc:
            return s
        s = IPV4_RE.sub(lambda m: m.group(0) if is_internal_ip(m.group(0)) else remember("PUB_IP", m.group(0)), s)
        s = IPV6_RE.sub(
            lambda m: (
                remember("PUB_IP", m.group(0))
                if valid_ip(m.group(0)) and not is_internal_ip(m.group(0))
                else m.group(0)
            ),
            s,
        )
        s = HASH_RE.sub(lambda m: remember("FILE_HASH", m.group(0)), s)

        def host(m: re.Match[str]) -> str:
            h = m.group(0)
            # Kurum içi ad buraya ulaştıysa maskeleyici kaçırmıştır: token'la örtme, aşağıdaki tarama gönderimi durdursun.
            internal = any(d.lower() in h.lower() for d in policy["internal_domains"])
            return h if internal or h.rsplit(".", 1)[-1].lower() in FILE_EXT else remember("EXT_DOMAIN", h)

        # URL içindeki host'u da yakalamak için bakış-geri koşulu olmayan sürüm kullanılır.
        return _HOST_ANYWHERE.sub(host, s)

    def walk(o: Any) -> Any:
        if isinstance(o, str):
            return mask_str(o)
        if isinstance(o, list):
            return [walk(x) for x in o]
        if isinstance(o, dict):
            return {k: walk(v) for k, v in o.items()}
        return o

    masked = walk(body)
    serialized = json.dumps(masked, ensure_ascii=False, sort_keys=True)
    return EgressPayload(masked, serialized, residual_scan(serialized, policy), reveal)


_HOST_ANYWHERE = re.compile(FQDN_RE.pattern.replace(r"(?<![\w@.\\/-])", r"(?<![\w@.-])"))


def residual_scan(serialized: str, policy: dict[str, Any]) -> list[str]:
    policy = {**DEFAULT_POLICY, **policy}
    found = [f"residual:{name}" for name, rx in _RESIDUAL if rx.search(serialized)]
    if any(rx.search(serialized) for rx in SECRET_PATTERNS):
        found.append("residual:secret")
    ips = IPV4_RE.findall(serialized) + [m for m in IPV6_RE.findall(serialized) if valid_ip(m)]
    if any(is_internal_ip(i) for i in ips) and "internal_ip" not in policy["disabled_classes"]:
        found.append("residual:internal_ip")
    if any(not is_internal_ip(i) for i in ips) and not policy["allow_public_ioc_egress"]:
        found.append("residual:public_ip")
    if any(_tckn_ok(m) for m in re.findall(r"(?<!\d)[1-9]\d{10}(?!\d)", serialized)):
        found.append("residual:national_id")
    if any(_is_entropic(m) for m in re.findall(r"[A-Za-z0-9+/_=-]{28,}", re.sub(r"(?<!\\)\\[nrt]", " ", serialized))):
        found.append("residual:high_entropy")
    low = serialized.lower()
    if any(d.lower() in low for d in policy["internal_domains"]) or any(
        re.search(rf"\w{re.escape(s)}\b", low) for s in policy["internal_suffixes"]
    ):
        found.append("residual:internal_domain")
    for key in ("organization_terms", "customer_terms"):
        if key.removesuffix("_terms") not in policy["disabled_classes"] and any(
            re.search(rf"(?i)(?<!\w){_term_regex(t)}(?!\w)", serialized) for t in policy[key] if len(t) >= 3
        ):
            found.append(f"residual:{key}")
    flat = re.sub(r"(?<!\\)\\[nrt]", " ", serialized)
    if any(looks_like_username(m) for m in _DOTTED.findall(flat)) or _NAMED_USER.search(flat):
        found.append("residual:username")
    if any(c and c.lower() in low for c in policy["canaries"]):
        found.append("residual:canary")
    return found


def external_blockers(cfg: Any, endpoint: str, settings: Settings, *, needs_secret: bool = True) -> list[str]:
    """Dış sağlayıcı için tüm onay koşulları. Boş liste = izin."""
    out = []
    if not settings.external_ai_enabled:
        out.append("external_ai_disabled")
    if not cfg.egress_approved:
        out.append("egress_not_approved")
    url = urlsplit(endpoint)
    if url.scheme != "https" and url.hostname not in ("localhost", "127.0.0.1"):
        out.append("endpoint_not_https")
    if (url.hostname or "").lower() not in settings.egress_hosts:
        out.append("host_not_allowlisted")
    if needs_secret and not settings.read_secret(cfg.secret_ref or ""):
        out.append("secret_missing")
    return out
