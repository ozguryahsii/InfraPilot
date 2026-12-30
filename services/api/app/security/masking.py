"""Sunucu tarafı maskeleme.

İki aşama vardır:
1. Saklama maskesi (bu dosya): kişi, kurum içi varlık ve sır bilgileri veritabanına yazılmadan önce token'a döner.
2. Çıkış maskesi (egress.py): genel IP, dış alan adı ve hash gibi IOC'ler de model isteğinde token'a döner.

Asıl değer hiçbir yerde saklanmaz. Vaka içi tutarlılık ve onaylı ilişkilendirme anahtarlı HMAC ile yapılır.
"""

import hashlib
import hmac
import ipaddress
import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

MASKING_ENGINE = "mask-1"

PREFIX = {
    "user": "USER",
    "email": "EMAIL",
    "host": "HOST",
    "internal_ip": "INT_IP",
    "ad_domain": "AD",
    "organization": "ORG",
    "customer": "CUSTOMER",
    "phone": "PHONE",
    "national_id": "NATIONAL_ID",
    "financial_id": "FIN_ID",
    "unknown_field": "FIELD",
}
# Kapatılamayan sınıflar: bunlar kapatılırsa maskeleme anlamını yitirir.
MANDATORY_CLASSES = ("secret", "user", "email", "national_id", "financial_id", "unknown_field")
OPTIONAL_CLASSES = ("host", "internal_ip", "ad_domain", "organization", "customer", "phone", "url_query", "path_user")

DEFAULT_POLICY: dict[str, Any] = {
    "disabled_classes": [],
    "internal_domains": [],
    "internal_suffixes": [".local", ".lan", ".corp", ".internal", ".intra"],
    "hostname_patterns": [
        r"[A-Z]{2,}[A-Z0-9]*(?:-[A-Z0-9]+)*-?[A-Z]*\d{2,}",
        r"[a-z]{2,}[a-z0-9]*(?:-[a-z0-9]+)*-[a-z]*\d{2,}",
    ],
    "organization_terms": [],
    "customer_terms": [],
    "canaries": [],
    "allow_public_ioc_egress": False,
}

# Kanonik alan adı -> davranış. Listede olmayan kolon tümüyle maskelenir (allowlist yaklaşımı).
FIELD_POLICY: dict[str, str] = {
    **dict.fromkeys(
        (
            "timestamp",
            "event_id",
            "action",
            "process",
            "parent_process",
            "file_hash",
            "signer",
            "src_port",
            "dst_port",
            "protocol",
            "bytes_sent",
            "bytes_received",
            "rule",
            "product",
            "severity",
            "country",
            "count",
            "status",
            "result",
            "session_id",
            "category",
            "driver",
            "app",
            "logon_type",
            "technique",
        ),
        "keep",
    ),
    **dict.fromkeys(("command_line", "file_path", "url", "domain", "role", "object", "message", "parameters"), "text"),
    **dict.fromkeys(("user", "target_user"), "user"),
    **dict.fromkeys(("host", "src_host", "dst_host"), "host"),
    **dict.fromkeys(("src_ip", "dst_ip", "ip"), "ip"),
}

FILE_EXT = {
    "exe",
    "dll",
    "sys",
    "inf",
    "cat",
    "ps1",
    "psm1",
    "bat",
    "cmd",
    "vbs",
    "js",
    "py",
    "sh",
    "txt",
    "log",
    "csv",
    "eml",
    "msg",
    "zip",
    "rar",
    "gz",
    "7z",
    "tar",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "ppt",
    "pptx",
    "pdf",
    "tmp",
    "dat",
    "ini",
    "xml",
    "json",
    "yml",
    "yaml",
    "cs",
    "so",
    "msi",
    "lnk",
    "html",
    "htm",
    "png",
    "jpg",
    "evtx",
    "pf",
}
_TLD = (
    "com|net|org|edu|gov|mil|int|info|biz|name|pro|aero|coop|museum|app|dev|cloud|online|site|website|store|shop|tech"
    "|xyz|top|club|live|icu|work|link|click|space|fun|host|press|email|digital|network|systems|solutions|services"
    "|support|company|agency|world|today|life|example|invalid|test|onion|bank|finance|security|[a-z]{2}"
)
IPV4_RE = re.compile(
    r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\w]|\.\d)"
)
IPV6_RE = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
FQDN_RE = re.compile(rf"(?i)(?<![\w@.\\/-])(?:[a-z0-9_](?:[a-z0-9_-]{{0,61}}[a-z0-9])?\.)+(?:{_TLD})(?![\w-]|\.\w)")
HASH_RE = re.compile(r"(?i)\b(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})\b")
EMAIL_RE = re.compile(r"(?i)[\w.+'%-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+")
_URL_RE = re.compile(r"(?i)\b(https?|ftp|hxxps?|wss?)://([^\s/?#\"'<>]+)([^\s?#\"'<>]*)(\?[^\s\"'<>]*)?(#[^\s\"'<>]*)?")
_AD_RE = re.compile(r"(?<![\w\\:/.])([A-Z][A-Z0-9_-]{1,14})\\([\w.$-]{2,64})(?!\\)")
_AD_SKIP = {"HKLM", "HKCU", "HKCR", "HKU", "HKCC", "BUILTIN", "AUTHORITY"}
_WELL_KNOWN = {
    "system",
    "local service",
    "network service",
    "administrators",
    "anonymous logon",
    "localsystem",
    "-",
    "",
}
_WIN_USER_PATH = re.compile(r"(?i)([a-z]:\\(?:users|documents and settings)\\)([^\\/:*?\"<>|\r\n]+)")
_NIX_USER_PATH = re.compile(r"(/(?:home|Users)/)([^/\s:]+)")
_UNC_RE = re.compile(r"(?<![\w\\])\\\\([\w.$-]+)(\\[^\s\"'<>|]*)?")
_PHONE_RE = re.compile(r"(?<![\w.])(?:\+90[\s-]?|0)\(?5\d{2}\)?[\s-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}(?!\w)")
_IBAN_RE = re.compile(r"\bTR\d{2}(?:\s?\d{4}){5}\s?\d{2}\b")
_TCKN_RE = re.compile(r"(?<![\w.-])[1-9]\d{10}(?![\w-])")
_CARD_RE = re.compile(r"(?<![\w.-])\d{4}([ -]?)\d{4}\1\d{4}\1\d{4}(?![\w-])")
_WORD_RE = re.compile(r"(?<![\w])\w[\w.$-]{2,62}[\w$](?!\w)")
_NOT_HOST = re.compile(
    r"(?i)^(?:SOC|CVE|CWE|KB|MS|ISO|UTF|SHA|MD|TLS|RFC|CAPEC|TA|EVT|RULE|INC|VK|HTTP|ASN?|WIN|X)-?\d"
)
TOKEN_RE = re.compile(
    r"\b(?:USER|EMAIL|HOST|INT_IP|AD|ORG|CUSTOMER|PHONE|NATIONAL_ID|FIN_ID|FIELD|PUB_IP|EXT_DOMAIN|FILE_HASH)_\d{3,}\b"
)

SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
    re.compile(r"\beyJ[\w-]{8,}\.[\w-]{4,}\.[\w-]*"),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\b(?:gh[pousr]_|github_pat_|xox[abprs]-|sk-|AIza|glpat-)[\w-]{16,}"),
]
_SECRET_KV = re.compile(
    r"(?i)(?P<k>(?<![a-z])(?:password|passwd|pwd|parola|şifre|sifre|secret|client_secret|api[_-]?key|apikey"
    r"|access[_-]?token|refresh[_-]?token|token|authorization|accountkey|sharedaccesskey|cookie|credential)s?)"
    r"(?P<sep>[\"']?\s*(?:[:=]|\s-?(?:asplaintext)\s)\s*(?:bearer\s+|basic\s+)?[\"']?)"
    r"(?P<v>(?!\[SECRET\])[^\s\"',;<>]{3,})"
)
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+(?!\[SECRET\])[\w.~+/=-]{12,}")
_ENTROPY = re.compile(r"(?<![\w/+=-])[A-Za-z0-9+/_=-]{28,}(?![\w/+=-])")


def _is_entropic(s: str) -> bool:
    if HASH_RE.fullmatch(s) or re.fullmatch(r"(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", s):
        return False
    return bool(re.search(r"[a-z]", s) and re.search(r"[A-Z]", s) and re.search(r"\d", s)) and len(set(s)) >= 14


def _tckn_ok(s: str) -> bool:
    d = [int(c) for c in s]
    return (sum(d[0:9:2]) * 7 - sum(d[1:8:2])) % 10 == d[9] and sum(d[:10]) % 10 == d[10]


def _luhn_ok(s: str) -> bool:
    d = [int(c) for c in s if c.isdigit()][::-1]
    return (sum(d[0::2]) + sum(sum(divmod(2 * x, 10)) for x in d[1::2])) % 10 == 0


def normalize(value: str) -> str:
    return value.strip().replace("İ", "i").replace("I", "i").replace("ı", "i").lower().replace("i̇", "i")


def _term_regex(term: str) -> str:
    """Büyük/küçük harf ve Türkçe i/ı farklarına dayanıklı desen."""
    return "".join("[iıİI]" if c in "iıİI" else (r"\s+" if c.isspace() else re.escape(c)) for c in term.strip())


def is_internal_ip(value: str) -> bool:
    ip = ipaddress.ip_address(value)
    # is_global değilse (özel, CGNAT, loopback, link-local) kurum içi say. Dokümantasyon blokları sentetik
    # veride "genel" IP yerine kullanılır.
    docs = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
    if any(ip.version == n.version and ip in n for n in map(ipaddress.ip_network, docs)):
        return False
    return not ip.is_global


def valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


@dataclass
class Masker:
    """Tek vaka için maskeleyici. known: (sınıf, hmac) -> token, önceki kanıt sürümlerinden yüklenir."""

    key: str
    scope: str  # organization id
    policy: dict[str, Any]
    policy_version: int = 0
    known: dict[tuple[str, str], str] = field(default_factory=dict)
    counts: Counter[str] = field(default_factory=Counter)
    created: dict[tuple[str, str], str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.policy = {**DEFAULT_POLICY, **self.policy}
        self._disabled = set(self.policy["disabled_classes"]) - set(MANDATORY_CLASSES)
        self._next: Counter[str] = Counter()
        for (cls, _), tok in self.known.items():
            self._next[cls] = max(self._next[cls], int(tok.rsplit("_", 1)[1]))
        self._entities: dict[str, tuple[str, str]] = {}  # yapılandırılmış alanlardan görülen değerler
        self._host_re = [re.compile(rf"(?<![\w.\\-])(?:{p})(?![\w-])") for p in self.policy["hostname_patterns"]]
        self._dict_re = [
            (cls, re.compile(rf"(?i)(?<!\w){_term_regex(t)}(?!\w)"))
            for cls in ("organization", "customer")
            for t in self.policy[f"{cls}_terms"]
            if len(t.strip()) >= 3
        ]

    # --- token üretimi ---
    def _hmac(self, cls: str, value: str) -> str:
        return hmac.new(self.key.encode(), f"{self.scope}|{cls}|{value}".encode(), hashlib.sha256).hexdigest()

    def token(self, cls: str, value: str) -> str:
        if cls in self._disabled:
            return value
        self.counts[cls] += 1
        k = (cls, self._hmac(cls, normalize(value)))
        tok = self.known.get(k)
        if not tok:
            self._next[cls] += 1
            tok = f"{PREFIX[cls]}_{self._next[cls]:03d}"
            self.known[k] = self.created[k] = tok
        return tok

    def _secret(self) -> str:
        self.counts["secret"] += 1
        return "[SECRET]"

    def _is_internal_domain(self, d: str) -> bool:
        d = normalize(d).strip(".")
        return any(d == x or d.endswith("." + x) for x in map(normalize, self.policy["internal_domains"])) or any(
            d.endswith(s) for s in self.policy["internal_suffixes"]
        )

    def _host(self, value: str) -> str:
        if valid_ip(value):
            return self._ip(value)
        return self.token("host", value.split(".")[0])

    def _ip(self, value: str) -> str:
        return self.token("internal_ip", value) if is_internal_ip(value) else value

    def _user(self, value: str) -> str:
        """DOMAIN\\kullanıcı, UPN ve sade ad aynı kişiye aynı token'ı verir."""
        v = value.strip()
        if normalize(v) in _WELL_KNOWN or TOKEN_RE.fullmatch(v):
            return v
        if "\\" in v:
            dom, _, name = v.rpartition("\\")
            if normalize(name) in _WELL_KNOWN or normalize(dom) in ("nt authority", "builtin"):
                return v
            self._remember(name, "user")
            return f"{self.token('ad_domain', dom)}\\{self.token('user', name)}"
        if "@" in v:
            return self._email(v)
        self._remember(v, "user")
        return self.token("user", v)

    def _email(self, v: str) -> str:
        local, _, dom = v.partition("@")
        if self._is_internal_domain(dom):
            self._remember(local, "user")
            return self.token("user", local)
        return self.token("email", v)

    def _remember(self, value: str, cls: str) -> None:
        if len(value.strip()) >= 4 and not value.strip().isdigit():
            self._entities[value.strip()] = (cls, value.strip())

    def _known_entity(self, word: str) -> str | None:
        for cls in ("user", "host"):
            tok = self.known.get((cls, self._hmac(cls, normalize(word))))
            if tok and cls not in self._disabled:
                self.counts[cls] += 1
                return tok
        return None

    # --- serbest metin ---
    def text(self, s: str) -> str:
        if not s:
            return s
        parts: list[str] = []

        def keep(tok: str) -> str:  # üretilen token'lar sonraki desenlere takılmasın
            parts.append(tok)
            return f"\ue000{chr(0xE100 + len(parts) - 1)}\ue001" if len(parts) < 0x1700 else tok

        def sub(rx: re.Pattern[str], fn: Callable[[re.Match[str]], str | None], text: str) -> str:
            def run(m: re.Match[str]) -> str:
                r = fn(m)
                return m.group(0) if r is None else keep(r)

            return rx.sub(run, text)

        s = re.sub(r"[\ue000-\uf8ff]", "", s)  # özel kullanım karakterleri girdide yer tutucu taklidi yapamasın
        s = sub(TOKEN_RE, lambda m: m.group(0), s)
        for rx in SECRET_PATTERNS:
            s = sub(rx, lambda m: self._secret(), s)
        s = _SECRET_KV.sub(lambda m: m["k"] + m["sep"] + keep(self._secret()), s)
        s = _BEARER.sub(lambda m: f"{m.group(1)} {keep(self._secret())}", s)
        s = _URL_RE.sub(lambda m: self._url(m, keep), s)
        s = sub(EMAIL_RE, lambda m: self._email(m.group(0)), s)
        s = _UNC_RE.sub(lambda m: "\\\\" + keep(self._host(m.group(1))) + ("\\[PATH]" if m.group(2) else ""), s)
        if "path_user" not in self._disabled:
            for rx in (_WIN_USER_PATH, _NIX_USER_PATH):
                s = rx.sub(
                    lambda m: (
                        m.group(1)
                        + (
                            m.group(2)
                            if normalize(m.group(2)) in ("public", "default")
                            else keep(self._user(m.group(2)))
                        )
                    ),
                    s,
                )
        s = sub(_AD_RE, lambda m: None if m.group(1) in _AD_SKIP else self._user(m.group(0)), s)
        s = sub(_IBAN_RE, lambda m: self.token("financial_id", m.group(0)), s)
        s = sub(_CARD_RE, lambda m: self.token("financial_id", m.group(0)) if _luhn_ok(m.group(0)) else None, s)
        s = sub(_TCKN_RE, lambda m: self.token("national_id", m.group(0)) if _tckn_ok(m.group(0)) else None, s)
        s = sub(_PHONE_RE, lambda m: self.token("phone", re.sub(r"\D", "", m.group(0))[-10:]), s)
        s = sub(IPV4_RE, lambda m: self._ip(m.group(0)), s)
        s = sub(IPV6_RE, lambda m: self._ip(m.group(0)) if valid_ip(m.group(0)) else None, s)
        for cls, rx in self._dict_re:
            s = sub(rx, lambda m, c=cls: self.token(c, m.group(0)), s)
        s = sub(FQDN_RE, lambda m: self._host(m.group(0)) if self._is_internal_domain(m.group(0)) else m.group(0), s)
        for value, (cls, original) in sorted(self._entities.items(), key=lambda x: -len(x[0])):
            s = sub(
                re.compile(rf"(?i)(?<!\w){_term_regex(value)}(?!\w)"), lambda m, c=cls, o=original: self.token(c, o), s
            )
        # Asıl değerler saklanmadığı için önceki kanıtlardaki kişi ve sunucular HMAC ile tanınır (ör. analist notu).
        if self.known:
            s = sub(_WORD_RE, lambda m: self._known_entity(m.group(0)), s)
        for rx in self._host_re:
            s = sub(rx, lambda m: None if _NOT_HOST.match(m.group(0)) else self._host(m.group(0)), s)
        s = sub(_ENTROPY, lambda m: self._secret() if _is_entropic(m.group(0)) else None, s)
        # Yer tutucular iç içe geçebilir (URL içindeki host gibi).
        for _ in range(4):
            if "\ue000" not in s:
                break
            s = re.sub("\ue000(.)\ue001", lambda m: parts[ord(m.group(1)) - 0xE100], s)
        return s

    def _url(self, m: re.Match[str], keep: Callable[[str], str]) -> str:
        scheme, authority, path, query, frag = m.groups()
        userinfo, _, hostport = authority.rpartition("@")
        host, colon, port = hostport.partition(":")
        if valid_ip(host):
            shown = self._ip(host)
        else:
            shown = self._host(host) if self._is_internal_domain(host) or "." not in host else host
        out = f"{scheme}://" + ("[SECRET]@" if userinfo else "") + shown + colon + port
        if userinfo:
            self.counts["secret"] += 1
        if (query or frag) and "url_query" not in self._disabled:
            self.counts["url_query"] += 1
            query = "?[QUERY]"
        # Yolun kendisi metin kurallarından geçer; yalnız başı korunur.
        return keep(out) + (path or "") + (query or "")

    # --- yapılandırılmış alan ---
    def field(self, name: str, value: Any) -> Any:
        if value is None or isinstance(value, bool | int | float):
            return value
        v = str(value)
        if not v.strip():
            return v
        kind = FIELD_POLICY.get(name)
        if kind == "user":
            return self._user(v) if len(v) <= 128 else self.token("user", v)
        if kind == "host":
            tok = self._host(v.strip())
            self._remember(v.split(".")[0], "host")
            return tok
        if kind == "ip" and valid_ip(v.strip()):
            return self._ip(v.strip())
        if kind == "ip" or kind is None:
            return self.token("unknown_field", v)
        return self.text(v)

    def learn(self, users: Iterable[str] = (), hosts: Iterable[str] = ()) -> None:
        """Serbest metinden önce yapılandırılmış alanlardaki varlıkları tanıtır."""
        for u in users:
            base = u.rpartition("\\")[2].partition("@")[0]
            if normalize(base) not in _WELL_KNOWN:
                self._remember(base, "user")
        for h in hosts:
            if not valid_ip(h):
                self._remember(h.split(".")[0], "host")
