"""EML ayrıştırma. Bütün içerik güvenilmeyen girdidir: hiçbir bağlantı açılmaz, hiçbir ek çalıştırılmaz."""

import hashlib
import re
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email import policy as email_policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from typing import Any

from app.core.config import Settings
from app.core.errors import QuarantinedError, RejectedError
from app.modules.soc.csvlog import CsvResult, decode, norm_key, parse_csv, parse_time

LABELS: dict[str, tuple[str, ...]] = {
    "incident_id": ("olayno", "olaynumarasi", "olayid", "incidentid", "incidentno", "ticketno", "vakano", "biletno"),
    "severity": ("onemderecesi", "onem", "seviye", "severity", "kritiklik", "oncelik", "priority"),
    "rule": ("kuraladi", "kural", "rulename", "rule", "alarmadi", "alertname", "usecase"),
    "event_at": ("olayzamani", "tespitzamani", "eventtime", "detectiontime", "zaman", "tarih"),
    "source_system": ("kaynaksistem", "logkaynagi", "logsource", "sourcesystem", "urun", "product"),
    "host": ("etkilenensunucu", "sunucu", "hostname", "host", "cihaz", "etkilenencihaz", "affectedhost", "makine"),
    "user": ("kullanici", "kullaniciadi", "hesap", "user", "username", "account", "islemyapan"),
    "target_user": ("hedefkullanici", "targetuser", "hedefhesap"),
    "src_ip": ("kaynakip", "sourceip", "srcip", "kaynakadres"),
    "dst_ip": ("hedefip", "destinationip", "dstip", "hedefadres"),
    "process": ("islemprocess", "process", "proses", "surec", "processname"),
    "parent_process": ("ustproses", "parentprocess", "ustsurec"),
    "command_line": ("komutsatiri", "commandline"),
    "action": ("aksiyon", "eylem", "action", "operasyon", "operation"),
    "role": ("rol", "role", "roladi"),
    "object": ("nesne", "object", "ortam", "environment", "kaynaknesne"),
    "file_hash": ("dosyahash", "hash", "sha256", "filehash"),
    "country": ("ulke", "country", "konum"),
    "rule_category": ("kategori", "category"),
}
_LABEL = {a: k for k, names in LABELS.items() for a in names}
_DESC = {"aciklama", "description", "detay", "detaylar", "analistnotu", "ozet", "summary", "socdegerlendirmesi"}
SEVERITY = {
    "kritik": "CRITICAL",
    "critical": "CRITICAL",
    "acil": "CRITICAL",
    "p1": "CRITICAL",
    "yuksek": "HIGH",
    "high": "HIGH",
    "p2": "HIGH",
    "orta": "MEDIUM",
    "medium": "MEDIUM",
    "p3": "MEDIUM",
    "dusuk": "LOW",
    "low": "LOW",
    "p4": "LOW",
    "bilgi": "INFORMATIONAL",
    "bilgilendirme": "INFORMATIONAL",
    "info": "INFORMATIONAL",
    "informational": "INFORMATIONAL",
}
# Yalnız deterministik anahtar kelime eşlemesi; eşleşme yoksa "other" kalır.
EVENT_TYPES: list[tuple[str, tuple[str, ...]]] = [
    ("exchange_admin", ("exchange", "mailbox", "transport rule", "inbox rule", "posta kutusu")),
    ("role_change", ("power platform", "rol degis", "role update", "role assign", "rol atama", "system administrator")),
    ("driver_activity", ("pnputil", "driver", "surucu")),
    (
        "auth_anomaly",
        (
            "kimlik dogrulama",
            "authentication",
            "sign-in",
            "oturum acma",
            "logon",
            "brute",
            "mfa",
            "parola",
            "password spray",
        ),
    ),
    (
        "network_traffic",
        (
            "firewall",
            "trafik",
            "traffic",
            "exfil",
            "byte",
            "beacon",
            "baglanti",
            "port tarama",
            "outbound",
            "data volume",
        ),
    ),
    ("process_execution", ("powershell", "komut", "script", "rundll32", "process", "proses")),
]
EXPECTED = {
    "driver_activity": ("host", "user", "process", "parent_process", "command_line"),
    "auth_anomaly": ("user", "src_ip", "country"),
    "exchange_admin": ("user", "action", "object"),
    "role_change": ("user", "target_user", "role"),
    "network_traffic": ("src_ip", "dst_ip"),
    "process_execution": ("host", "user", "process", "command_line"),
}

_MAGIC = [
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),
    (b"MZ", "executable"),
    (b"\x7fELF", "executable"),
    (b"\xd0\xcf\x11\xe0", "ole"),
    (b"Rar!", "archive"),
    (b"7z\xbc\xaf", "archive"),
    (b"\x1f\x8b", "archive"),
    (b"%PDF", "pdf"),
    (b"\xca\xfe\xba\xbe", "executable"),
    (b"#!", "script"),
    (b"{\\rtf", "rtf"),
]
_GREETING = re.compile(r"(?i)^(sayın|merhaba|iyi çalışmalar|saygılarımızla|aşağıdaki olay tespit)\b.{0,60}$")
_INJECTION = re.compile(
    r"(?i)(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier)|system\s*prompt|you are now"
    r"|(önceki|yukarıdaki|tüm)\s+(tüm\s+)?(talimat|yönerge|kural)\w*\s+(yok say|unut|dikkate alma|görmezden gel)"
    r"|(api\s*key|anahtar\w*)\s+(gönder|yaz|paylaş|send|reveal|print)|<\|?(system|im_start)"
)


class _Text(HTMLParser):
    """HTML'yi düz metne çevirir. script/style/görünmez içerik atılır; hiçbir adres yüklenmez."""

    SKIP = {"script", "style", "head", "title", "template", "noscript", "svg", "object", "iframe"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.skip = 0
        self.remote = 0
        self.hidden = 0
        self._stack: list[tuple[str, bool]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: (v or "") for k, v in attrs}
        if tag in ("img", "link", "iframe", "object", "embed") and (a.get("src") or a.get("href") or a.get("data")):
            self.remote += 1
        if tag in ("br", "tr", "p", "div", "li", "h1", "h2", "h3", "h4", "table"):
            self.out.append("\n")
        elif tag in ("td", "th"):
            self.out.append("\t")
        if tag not in ("br", "img", "hr", "input", "meta", "link", "col", "area", "base", "embed", "wbr"):
            style = a.get("style", "").replace(" ", "").lower()
            hide = tag in self.SKIP or "display:none" in style or "visibility:hidden" in style or "font-size:0" in style
            self.hidden += hide and tag not in self.SKIP
            self._stack.append((tag, hide))
            self.skip += hide

    def handle_endtag(self, tag: str) -> None:
        if any(t == tag for t, _ in self._stack):
            while self._stack:
                t, hide = self._stack.pop()
                self.skip -= hide
                if t == tag:
                    break
        if tag in ("p", "div", "tr", "table"):
            self.out.append("\n")

    def handle_data(self, data: str) -> None:
        if not self.skip:
            self.out.append(re.sub(r"\s+", " ", data))


def html_to_text(html: str) -> tuple[str, int, int]:
    p = _Text()
    p.feed(html)
    p.close()
    return "".join(p.out), p.remote, p.hidden


@dataclass
class ParsedMail:
    subject: str
    sender: str
    message_id: str | None
    sent_at: datetime | None
    received_at: datetime | None
    fields: dict[str, str]
    description: str
    severity: str
    event_type: str
    event_at: datetime | None
    csvs: list[CsvResult] = field(default_factory=list)
    text_attachments: list[tuple[str, str]] = field(default_factory=list)
    attachments: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[dict[str, Any]] = field(default_factory=list)
    body_hash: str = ""

    def warn(self, code: str, **detail: Any) -> None:
        self.warnings.append({"code": code, **detail})


def _header(msg: EmailMessage, name: str) -> str:
    try:
        return re.sub(r"[\r\n\t]+", " ", str(msg.get(name, ""))).strip()
    except Exception:  # bozuk başlık ayrıştırıcıyı düşürmesin
        return ""


def _date(raw: str) -> datetime | None:
    try:
        d = parsedate_to_datetime(raw)
        return (d if d.tzinfo else d.replace(tzinfo=UTC)).astimezone(UTC)
    except (TypeError, ValueError, IndexError):
        return None


def safe_name(name: str | None, idx: int) -> str:
    n = re.sub(r"[\x00-\x1f\x7f]", "", (name or "").replace("\\", "/").rsplit("/", 1)[-1]).strip(". ")
    return n[:120] or f"ek-{idx}"


def classify(name: str, data: bytes) -> tuple[str, str | None]:
    for sig, kind in _MAGIC:
        if data.startswith(sig):
            return "quarantined", kind
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in ("csv", "txt", "log", "tsv"):
        return "quarantined", f"extension:{ext or 'none'}"
    if b"\x00" in data[:4096] and not data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "quarantined", "binary"
    return ("csv" if ext in ("csv", "tsv") else "text"), None


def _split_fields(text: str) -> tuple[dict[str, str], str]:
    fields: dict[str, str] = {}
    desc: list[str] = []
    in_desc = False
    for raw in text.splitlines():
        line = raw.strip(" \t\r\u00a0•*-")
        if line and _GREETING.match(line):
            continue
        if not line:
            if in_desc and desc and desc[-1]:
                desc.append("")
            continue
        m = re.match(r"^([^:\t]{2,40}?)\s*(?::|\t)\s*(.*)$", line)
        key = norm_key(m.group(1)) if m else ""
        if m and key in _DESC:
            in_desc = True
            if m.group(2):
                desc.append(m.group(2))
        elif m and key in _LABEL and m.group(2).strip():
            fields.setdefault(_LABEL[key], m.group(2).strip()[:1000])
        else:
            desc.append(line)
    return fields, "\n".join(desc).strip()


def detect_type(*texts: str | None) -> str:
    hay = " ".join(t for t in texts if t).translate(str.maketrans("ıİşŞğĞüÜöÖçÇ", "iIsSgGuUoOcC")).lower()
    return next((t for t, words in EVENT_TYPES if any(w in hay for w in words)), "other")


def parse_eml(data: bytes, s: Settings) -> ParsedMail:
    if len(data) > s.max_eml_bytes:
        raise RejectedError("EML_TOO_LARGE", "Dosya boyutu sınırı aşıldı")
    deadline = time.monotonic() + s.max_parse_seconds
    head = data[:65536]
    if b"\x00" in head or not re.search(rb"(?im)^(from|subject|date|message-id|received|mime-version):", head):
        raise RejectedError("NOT_EML", "Dosya geçerli bir EML değil")
    try:
        msg: EmailMessage = BytesParser(policy=email_policy.default).parsebytes(data)  # type: ignore[assignment]
        parts = list(msg.walk())
    except Exception as e:
        raise RejectedError("EML_MALFORMED", "MIME yapısı okunamadı") from e
    if len(parts) > 200:
        raise RejectedError("EML_TOO_MANY_PARTS", "MIME parça sayısı sınırı aşıldı")
    types = {p.get_content_type() for p in parts}
    if types & {"application/pkcs7-mime", "application/x-microsoft-rpmsg-message", "multipart/encrypted"} or any(
        (p.get_filename() or "").lower().endswith((".rpmsg", ".p7m")) for p in parts
    ):
        raise QuarantinedError("PROTECTED_MESSAGE", "Korumalı/şifreli mesaj; içerik okunamaz")

    out = ParsedMail(
        subject=_header(msg, "Subject")[:500],
        sender=_header(msg, "From"),
        message_id=_header(msg, "Message-ID")[:500] or None,
        sent_at=_date(_header(msg, "Date")),
        received_at=None,
        fields={},
        description="",
        severity="UNKNOWN",
        event_type="other",
        event_at=None,
    )
    received = [str(r) for r in (msg.get_all("Received") or [])]
    if received:
        out.received_at = _date(received[0].rpartition(";")[2].strip())

    plain: list[str] = []
    html: list[str] = []
    digests: list[str] = []
    n = 0
    for p in parts:
        if p.is_multipart():
            if p.get_content_type() == "message/rfc822":
                out.warn("NESTED_MESSAGE_IGNORED")
            continue
        try:
            payload = p.get_payload(decode=True) or b""
        except Exception:
            out.warn("PART_UNREADABLE")
            continue
        fname, ctype = p.get_filename(), p.get_content_type()
        if ctype in ("text/plain", "text/html") and not fname and p.get_content_disposition() != "attachment":
            try:
                t = p.get_content()
            except (LookupError, UnicodeError, KeyError):
                t, _ = decode(payload)
                out.warn("BODY_CHARSET_FALLBACK")
            (plain if ctype == "text/plain" else html).append(str(t))
            continue
        n += 1
        if n > s.max_attachments:
            out.warn("ATTACHMENT_LIMIT", limit=s.max_attachments)
            break
        name = safe_name(fname, n)
        kind, why = classify(name, payload)
        sha = hashlib.sha256(payload).hexdigest()
        digests.append(sha)
        info = {"name": name, "mime": ctype, "size": len(payload), "sha256": sha, "status": kind, "reason": why}
        out.attachments.append(info)
        if kind == "quarantined":
            out.warn("ATTACHMENT_QUARANTINED", attachment=name, reason=why)
        elif kind == "csv":
            r = parse_csv(
                name,
                payload,
                max_rows=s.max_csv_rows,
                sample_rows=s.sample_rows_per_attachment,
                tz=s.source_timezone,
                deadline=deadline,
            )
            info["rows"] = r.row_count
            out.csvs.append(r)
            out.warnings.extend(r.warnings)
        else:
            t, _ = decode(payload)
            if len(t) > 20_000:
                out.warn("TEXT_TRUNCATED", attachment=name)
            out.text_attachments.append((name, t[:20_000]))

    body = "\n".join(plain).strip()
    if html:
        t, remote, hidden = html_to_text("\n".join(html))
        if remote:
            out.warn("REMOTE_CONTENT_BLOCKED", count=remote)
        if hidden:
            out.warn("HIDDEN_HTML_REMOVED", count=hidden)
        body = body or t.strip()
    if len(body) > s.max_text_chars:
        body = body[: s.max_text_chars]
        out.warn("BODY_TRUNCATED")
    if not body:
        out.warn("BODY_EMPTY")
    out.fields, out.description = _split_fields(body)
    out.body_hash = hashlib.sha256("\x1e".join([out.subject, body, *digests]).encode()).hexdigest()

    if (pid := out.fields.get("incident_id")) and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{2,63}", pid):
        del out.fields["incident_id"]
        out.warn("INCIDENT_ID_INVALID")
    if not out.fields.get("incident_id"):
        if m := re.search(r"\b(SOC-\d{4}-\d{3,8}|INC-?\d{5,12})\b", out.subject + "\n" + body):
            out.fields["incident_id"] = m.group(1)
        else:
            out.warn("INCIDENT_ID_MISSING")
    out.severity = SEVERITY.get(norm_key(out.fields.get("severity", "")), "UNKNOWN")
    if out.severity == "UNKNOWN":
        out.warn("SEVERITY_MISSING")
    if raw := out.fields.get("event_at"):
        out.event_at = parse_time(raw, s.source_timezone)
        if not out.event_at:
            out.warn("TIMESTAMP_UNPARSEABLE", field="event_at")
    out.event_type = detect_type(out.fields.get("rule"), out.subject)
    if out.event_type == "other" and not out.fields.get("rule"):
        out.event_type = detect_type(out.description[:2000], out.fields.get("process"))
    seen = set(out.fields) | {v for c in out.csvs for v in c.mapped.values()}
    if missing := [f for f in EXPECTED.get(out.event_type, ()) if f not in seen]:
        out.warn("FIELDS_MISSING", fields=missing)
    blob = "\n".join(
        [
            out.subject,
            body,
            *(t for _, t in out.text_attachments),
            *(" ".join(r.values()) for c in out.csvs for _, r in c.samples),
        ]
    )
    if _INJECTION.search(blob):
        out.warn("PROMPT_INJECTION_SUSPECTED")
    return out
