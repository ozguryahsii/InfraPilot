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

MASKING_ENGINE = "mask-2"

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
_CCTLD = (
    "ac|ad|ae|af|ag|ai|al|am|ao|aq|ar|as|at|au|aw|ax|az|ba|bb|bd|be|bf|bg|bh|bi|bj|bm|bn|bo|br|bs|bt|bw|by|bz|ca|cc|cd"
    "|cf|cg|ch|ci|ck|cl|cm|cn|co|cr|cu|cv|cw|cx|cy|cz|de|dj|dk|dm|do|dz|ec|ee|eg|er|es|et|eu|fi|fj|fk|fm|fo|fr|ga|gd|ge"
    "|gf|gg|gh|gi|gl|gm|gn|gp|gq|gr|gs|gt|gu|gw|gy|hk|hm|hn|hr|ht|hu|id|ie|il|im|in|io|iq|ir|is|it|je|jm|jo|jp|ke|kg|kh"
    "|ki|km|kn|kp|kr|kw|ky|kz|la|lb|lc|li|lk|lr|ls|lt|lu|lv|ly|ma|mc|md|me|mg|mh|mk|ml|mm|mn|mo|mp|mq|mr|ms|mt|mu|mv|mw"
    "|mx|my|mz|na|nc|ne|nf|ng|ni|nl|no|np|nr|nu|nz|om|pa|pe|pf|pg|ph|pk|pl|pm|pn|pr|ps|pt|pw|py|qa|re|ro|rs|ru|rw|sa|sb"
    "|sc|sd|se|sg|sh|si|sk|sl|sm|sn|so|sr|ss|st|su|sv|sx|sy|sz|tc|td|tf|tg|th|tj|tk|tl|tm|tn|to|tr|tt|tv|tw|tz|ua|ug|uk"
    "|us|uy|uz|va|vc|ve|vg|vi|vn|vu|wf|ws|ye|yt|za|zm|zw"
)
_TLD = (
    "com|net|org|edu|gov|mil|int|info|biz|name|pro|aero|coop|museum|app|dev|cloud|online|site|website|store|shop|tech"
    "|xyz|top|club|live|icu|work|link|click|space|fun|host|press|email|digital|network|systems|solutions|services"
    "|support|company|agency|world|today|life|example|invalid|test|onion|bank|finance|security"
    "|art|bar|beauty|bid|blog|bond|buzz|cam|cfd|cyou|download|games|group|guru|hair|help|lat|lol|loan|media|mom|monster"
    "|ninja|one|ooo|page|party|pics|pub|quest|racing|rest|review|rocks|run|sbs|skin|stream|studio|surf|trade|vip|wang"
    f"|webcam|wiki|win|zone|{_CCTLD}"
)
IPV4_RE = re.compile(
    r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\w]|\.\d)"
)
IPV6_RE = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
FQDN_RE = re.compile(rf"(?i)(?<![\w@.\\/-])(?:[a-z0-9_](?:[a-z0-9_-]{{0,61}}[a-z0-9])?\.)+(?:{_TLD})(?![\w-]|\.\w)")
HASH_RE = re.compile(r"(?i)\b(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})\b")
EMAIL_RE = re.compile(r"(?i)(?<![\w.+'%-])[\w.+'%-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+")
_URL_RE = re.compile(r"(?i)\b(https?|ftp|hxxps?|wss?)://([^\s/?#\"'<>]+)([^\s?#\"'<>]*)(\?[^\s\"'<>]*)?(#[^\s\"'<>]*)?")
_AD_RE = re.compile(r"(?<![\w\\:/.])([A-Z][A-Z0-9_-]{1,14})\\([\w.$-]{2,64})(?!\\)")
_AD_DOTTED = re.compile(r"(?i)(?<![\w\\:/.])[a-z][a-z0-9_-]{1,14}\\([^\W\d_][\w-]*(?:\.[\w-]+){1,2})(?![\\\w])")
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

# ad.soyad biçimindeki hesap adları. Bitişik yazılmış iki cümle ("bitti.Yeni") büyük harf düzeninden ayırt edilir.
DOTTED_RE = re.compile(
    r"(?<![\w@./$\\])(?:[^\W\d_]{1,8}[-_])?[^\W\d_]+(?:-[^\W\d_]+)?(?:\.[^\W\d_]+(?:-[^\W\d_]+)?){1,2}\d{0,4}(?![\w@(\\-]|\.\w)"
)
# Bu sözcüklerden birini taşıyan noktalı ad teknik addır (olay adı, .NET sınıfı, betik nesnesi).
_TECH_WORDS = frozenset(
    "access account action activity adodb agent alert api app audit auth authentication azure client cloud cmd com config"
    " connection console data db default detection device directory dns document domain driver email endpoint error event"
    " excel exchange exec failed failure file firewall function graph group host http https identity index info install io"
    " java javax kernel log login logon logout mail main management method microsoft module net network object office org"
    " outlook password path policy portal powershell process profile proxy python query registry request response role root"
    " rule schema schemas script scripting security server service session setup shell sign signin software source sql"
    " status success system target task threading threat tls token traffic type update user users version vpn warning web"
    " address bytes category city code country destination geo hash indicator ip name observer packets parent port region severity"
    " webclient win windows word wscript www xml".split()
)
_CTX = r"[\w.$-]"
_NAME = r"[^\W\d_a-zçğıöşü][^\W\d_A-ZÇĞİÖŞÜ]+"  # Baş harfi büyük sözcük
# Türkçe bildirimlerde kişi çoğu zaman yanındaki sözcükten anlaşılır: "x kullanıcısının", "x isimli hesap", "User: x".
_USER_CONTEXT = [
    re.compile(
        rf"(?<![\w\ue001])({_NAME}(?:\s+{_NAME}){{1,2}})\s+(?i:(?:adlı|isimli)\s+)?(?i:kullanıcı|hesab|personel|çalışan)"
    ),
    re.compile(
        rf"(?i)(?<![\w.$-])({_CTX}{{3,64}})['’\")]*\s+(?:adlı|isimli)\s+(?:\w+\s+)?(?:kullanıcı|hesa[pb]|personel|çalışan)"
    ),
    re.compile(rf"(?i)(?<![\w.$-])({_CTX}{{3,64}})['’\")]*\s+(?:kullanıcısı|hesabı)"),
    re.compile(
        rf"(?i)(?<![\w.$-])((?=[\w.$-]*[\d._])[a-z]{_CTX}{{2,63}})['’\")]*\s+(?:kullanıcı|hesa[pb]|user|account)"
    ),
    re.compile(
        rf"(?i)(?<!\w)(?:kullanıcı|hesap|user|account|login)(?:[ _-]?(?:adı|ismi|name|id))?\s*[:=]\s*[\"'(]?({_CTX}{{3,64}})"
    ),
    re.compile(
        rf"(?i)(?<!\w)(?:user(?:name)?|account|kullanıcı(?:sı)?|hesap)\s+[\"'(]?((?=[\w.$-]*[\d._])[a-z]{_CTX}{{2,63}})"
    ),
    re.compile(rf"(?<!\w)(?i:sayın)[ \t]+({_NAME}(?:[ \t]+{_NAME}){{0,2}})"),
    re.compile(rf"(?<!\w)({_NAME}(?:[ \t]+{_NAME}){{0,2}})[ \t]+(?:Bey|Hanım|BEY|HANIM)(?!\w)"),
]
# Etiketli satır: "Hedef Kullanıcı Bilgisi : Ad Soyad" ya da tablo hücresi olarak alt satırdaki değer.
_USER_LINE = re.compile(
    r"(?im)^[ \t•*-]{0,20}(?:[^\n:\t=]{0,30}[ \t_])?(?:kullanıcı|user|username|account|hesap|personel|çalışan|yönetici)"
    r"(?:[ \t_-]?(?:adı|ismi|bilgisi|name|id|hesabı|e-?posta(?:sı)?))?[ \t]{0,20}(?:[:\t=][ \t]{0,20}(?:\n[ \t]{0,20})?|\n[ \t]{0,20})"
    r"([^\s:][^\n:]{1,79})$"
)
# Bağlamda geçse de kişi adı olmayan sözcükler.
_NOT_USER = frozenset(
    "admin administrator root guest system local domain servis service yetkili ilgili bir bu şu aynı farklı yeni eski"
    " kurum kurumsal vpn office exchange azure entra microsoft windows linux sql web mail e-posta posta test tüm her hiçbir"
    " diğer söz konusu mevcut normal standart son hedef kaynak başka birden çok etkilenen ayrıcalıklı the this that user"
    " users account name unknown none null yok bilinmiyor active directory yönetici sistem uygulama veritabanı oturum"
    " müşteri misafir ortak paylaşılan anonim geçersiz geçerli kilitli pasif aktif yerel uzak dış iç ad saas aws bulut"
    " kullanıcı hesap kullanıcısı hesabı yetkilisi yetkililer ekip ekibi birimi bilgi adı isimli adlı ve veya ile için"
    " tarafından ait olan olarak has was is not and for with from failed success".split()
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
_ENTROPY = re.compile(r"[A-Za-z0-9+/_=-]{28,}")
_GUID_OR_HASH = re.compile(
    r"(?i)(?<![0-9a-f])(?:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f])"
)


def _readable(part: str) -> bool:
    """ "MultipleFailedLogons2" gibi bitişik sözcükler; rastgele dizide büyük-küçük harf çok daha sık değişir."""
    if not part or part.isdigit():
        return True
    word = re.sub(r"\d{1,4}$", "", part)
    return word.isalpha() and (len(word) <= 4 or len(word) >= 3.5 * len(re.findall(r"[A-Z]+[a-z]*|[a-z]+", word)))


def _is_entropic(s: str) -> bool:
    """Anahtar ya da oturum kimliği gibi görünen dizi. Token, GUID, hash, yol ve bitişik sözcükler sayılmaz."""
    rest = _GUID_OR_HASH.sub("/", TOKEN_RE.sub("/", s))
    if all(_readable(p) for p in re.split(r"[/_+=-]", rest)):
        return False
    return bool(re.search(r"[a-z]", rest) and re.search(r"[A-Z]", rest) and re.search(r"\d", rest)) and (
        len(set(rest)) >= 14
    )


def _tckn_ok(s: str) -> bool:
    d = [int(c) for c in s]
    return (sum(d[0:9:2]) * 7 - sum(d[1:8:2])) % 10 == d[9] and sum(d[:10]) % 10 == d[10]


def _luhn_ok(s: str) -> bool:
    d = [int(c) for c in s if c.isdigit()][::-1]
    return (sum(d[0::2]) + sum(sum(divmod(2 * x, 10)) for x in d[1::2])) % 10 == 0


def normalize(value: str) -> str:
    return value.strip().replace("İ", "i").replace("I", "i").replace("ı", "i").lower().replace("i̇", "i")


def looks_like_username(s: str) -> bool:
    """ad.soyad, a.soyad ya da ön ekli biçimi; alan adı, dosya ve teknik adlar hariç."""
    if not DOTTED_RE.fullmatch(s) or FQDN_RE.fullmatch(s) or s.rsplit(".", 1)[-1].lower() in FILE_EXT:
        return False
    parts = re.sub(r"\d+$", "", s).split(".")
    if max(map(len, parts)) < 3 or any(w in _TECH_WORDS for p in parts for w in re.split(r"[-_]", normalize(p))):
        return False
    return s == s.lower() or s == s.upper() or all(p[0].isupper() and p[1:] == p[1:].lower() for p in parts)


_FOLD = {c: f"[{g}{g.upper()}]" for g in ("cç", "gğ", "iıİ", "oö", "sş", "uü") for c in g}


def _person_regex(username: str) -> str | None:
    """ayse.deneme -> "Ayşe Deneme" / "Deneme, Ayşe"; Türkçe harfler sadeleştirilmiş olabilir."""
    parts = re.sub(r"\d+$", "", username).lower().split(".")
    if len(parts) < 2 or any(len(p) < 2 or not p.isalpha() for p in parts):
        return None
    f = ["".join(_FOLD.get(c, re.escape(c)) for c in p) for p in parts]
    return r"\s+".join(f) + "|" + f[-1] + r",?\s+" + r"\s+".join(f[:-1])


def _term_regex(term: str) -> str:
    """Büyük/küçük harf ve Türkçe i/ı farklarına dayanıklı desen."""
    return "".join("[iıİI]" if c in "iıİI" else (r"\s+" if c.isspace() else re.escape(c)) for c in term.strip())


_NOT_USER_N = frozenset(map(normalize, _NOT_USER))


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

    def discover(self, *texts: str) -> None:
        """Serbest metindeki kullanıcı adlarını tanır; text() bunları her geçtiği yerde maskeler."""
        for s in texts:
            for m in _USER_LINE.finditer(s):
                self._person(m.group(1), whole=True)
            for rx in _USER_CONTEXT:
                for m in rx.finditer(s):
                    self._person(m.group(1))
            for m in DOTTED_RE.finditer(s):
                if looks_like_username(m.group(0)):
                    self._remember(m.group(0), "user")

    def _person(self, value: str, *, whole: bool = False) -> None:
        v = value.strip(" \t\r.,;'\"()-•*")
        if "\ue000" in v or "\\" in v or "@" in v or valid_ip(v) or not re.search(r"[^\W\d_]", v):
            return
        words = v.split()
        if whole and len(words) > 4:
            return
        # "İlgili Ayşe Deneme kullanıcısı": baştaki genel sözcük ada dahil değildir.
        while words and normalize(words[0]) in _NOT_USER_N:
            words.pop(0)
        v = " ".join(words)
        if not words or all(normalize(w) in _NOT_USER_N for w in words) or normalize(v) in _WELL_KNOWN:
            return
        if FQDN_RE.fullmatch(v) or (len(words) == 1 and v.rsplit(".", 1)[-1].lower() in FILE_EXT and "." in v):
            return
        if len(v) >= 3:
            self._entities.setdefault(v, ("user", v))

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
        s = sub(_AD_DOTTED, lambda m: self._user(m.group(0)) if looks_like_username(m.group(1)) else None, s)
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
        self.discover(s)
        for name in sorted((v for c, v in self._entities.values() if c == "user"), key=len, reverse=True):
            if rx := _person_regex(name):
                s = sub(re.compile(rf"(?i)(?<!\w)(?:{rx})(?!\w)"), lambda m, n=name: self.token("user", n), s)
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
