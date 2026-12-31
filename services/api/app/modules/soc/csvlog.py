"""CSV/log ekleri: satır satır okunur, toplamlar kaynak satırlardan deterministik hesaplanır.

Tekilleştirme kuralı (ADR-0006):
* Satırda oturum kimliği varsa aynı session_id tek akıştır; byte sayaçları kümülatif kabul edilir ve en büyüğü alınır.
* Oturum kimliği yoksa tüm kolonları aynı olan satır yinelenmiş kayıttır ve bir kez sayılır.
"""

import csv
import hashlib
import io
import re
import time
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

from app.core.errors import RejectedError

ALIASES: dict[str, tuple[str, ...]] = {
    "timestamp": (
        "time",
        "timestamp",
        "date",
        "datetime",
        "zaman",
        "tarih",
        "olayzamani",
        "eventtime",
        "timegenerated",
    ),
    "event_id": ("eventid", "eventcode", "olaykodu"),
    "action": ("action", "aksiyon", "islem", "operation", "activity", "eylem", "cmdlet"),
    "process": ("process", "processname", "image", "proses", "surec"),
    "parent_process": ("parentprocess", "parentimage", "ustproses", "parentprocessname"),
    "command_line": ("commandline", "cmdline", "komutsatiri", "command"),
    "file_path": ("filepath", "path", "dosyayolu", "targetfilename"),
    "file_hash": ("hash", "sha256", "sha1", "md5", "filehash", "dosyahash"),
    "signer": ("signer", "publisher", "imzalayan", "signaturestatus"),
    "driver": ("driver", "drivername", "surucu"),
    "user": (
        "user",
        "username",
        "account",
        "accountname",
        "kullanici",
        "actor",
        "userprincipalname",
        "upn",
        "initiatedby",
    ),
    "target_user": ("targetuser", "hedefkullanici", "targetaccount", "target"),
    "host": ("host", "hostname", "computer", "computername", "device", "devicename", "sunucu", "makine"),
    "src_host": ("srchost", "sourcehost", "kaynaksunucu"),
    "dst_host": ("dsthost", "destinationhost", "hedefsunucu"),
    "src_ip": ("srcip", "sourceip", "src", "kaynakip", "clientip", "ipaddress", "sourceaddress"),
    "dst_ip": ("dstip", "destinationip", "destip", "dst", "hedefip", "destinationaddress"),
    "src_port": ("srcport", "sourceport", "kaynakport"),
    "dst_port": ("dstport", "destinationport", "destport", "hedefport", "port"),
    "protocol": ("protocol", "proto", "protokol"),
    "bytes_sent": ("bytessent", "sentbytes", "bytesout", "gonderilenbyte", "sentbyte", "gonderilen"),
    "bytes_received": ("bytesreceived", "receivedbytes", "bytesin", "rcvdbyte", "alinanbyte", "bytesrcvd", "alinan"),
    "session_id": ("sessionid", "flowid", "oturumid", "connectionid"),
    "rule": ("rule", "rulename", "policy", "policyname", "kural"),
    "result": ("result", "sonuc", "outcome", "resultstatus"),
    "status": ("status", "durum", "statuscode"),
    "country": ("country", "ulke", "location"),
    "app": ("app", "application", "uygulama", "clientapp"),
    "role": ("role", "rolename", "rol"),
    "object": ("object", "objectname", "nesne", "resource", "environment"),
    "parameters": ("parameters", "parametreler", "modifiedproperties"),
    "message": ("message", "mesaj", "description", "aciklama", "details"),
    "url": ("url", "uri", "requesturl"),
    "domain": ("domain", "alanadi", "fqdn", "query"),
    "logon_type": ("logontype", "oturumturu"),
    "category": ("category", "kategori", "type", "tur"),
    "count": ("count", "sayi", "adet"),
    "severity": ("severity", "onem", "level"),
}
_LOOKUP = {a: k for k, names in ALIASES.items() for a in names}
_TR = str.maketrans("ıİşŞğĞüÜöÖçÇ", "iIsSgGuUoOcC")
_SUMMARY_FIELDS = ("action", "process", "result", "event_id", "country", "dst_port", "rule", "app", "status")


def norm_key(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.translate(_TR).lower())


_TIME_FORMATS = (
    "%d.%m.%Y %H:%M:%S",
    "%d.%m.%Y %H:%M",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%d/%m/%Y %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
)


def parse_time(raw: str, tz: str) -> datetime | None:
    s = raw.strip()
    if m := re.search(r"\(?(?:UTC|GMT)\s*([+-]\d{1,2})(?::?(\d{2}))?\)?$", s):
        s = s[: m.start()].strip() + f"{int(m.group(1)):+03d}:{m.group(2) or '00'}"
        # "28.12.2026 14:32:10+03:00" biçimini ISO'ya çevir
        if d := re.match(r"(\d{2})[./](\d{2})[./](\d{4})\s+(.*)", s):
            s = f"{d[3]}-{d[2]}-{d[1]}T{d[4]}"
        if re.search(r"T\d{2}:\d{2}[+-]", s):
            s = re.sub(r"(T\d{2}:\d{2})([+-])", r"\1:00\2", s)
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=ZoneInfo(tz))
    except ValueError:
        pass
    for f in _TIME_FORMATS:
        try:
            return datetime.strptime(s, f).replace(tzinfo=ZoneInfo(tz))
        except ValueError:
            continue
    return None


def parse_bytes(raw: str) -> int | None:
    """Yalnız kesin tam sayı. '1.500' gibi tek ayraçlı değer belirsizdir (1500 mü 1,5 mi) ve reddedilir."""
    s = raw.strip()
    if re.fullmatch(r"\d{1,18}", s):
        return int(s)
    if re.fullmatch(r"\d{1,3}(?:\.\d{3}){2,5}", s) or re.fullmatch(r"\d{1,3}(?:,\d{3}){2,5}", s):
        return int(re.sub(r"\D", "", s))
    return None


def decode(data: bytes) -> tuple[str, str]:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace"), "utf-16"
    try:
        return data.decode("utf-8-sig"), "utf-8"
    except UnicodeDecodeError:
        return data.decode("cp1254", errors="replace"), "windows-1254"


@dataclass
class CsvResult:
    name: str
    encoding: str = "utf-8"
    delimiter: str = ","
    columns: list[str] = field(default_factory=list)
    mapped: dict[str, str] = field(default_factory=dict)
    unmapped: list[str] = field(default_factory=list)
    row_count: int = 0
    duplicate_rows: int = 0
    malformed_rows: int = 0
    truncated: bool = False
    first_time: datetime | None = None
    last_time: datetime | None = None
    totals: dict[str, dict[str, Any]] = field(default_factory=dict)
    top: dict[str, list[tuple[str, int]]] = field(default_factory=dict)
    distinct: dict[str, int] = field(default_factory=dict)
    top_flows: list[dict[str, Any]] = field(default_factory=list)
    samples: list[tuple[int, dict[str, str]]] = field(default_factory=list)
    warnings: list[dict[str, Any]] = field(default_factory=list)

    def warn(self, code: str, **detail: Any) -> None:
        self.warnings.append({"code": code, "attachment": self.name, **detail})


def _sniff(sample: str) -> str:
    head = sample.splitlines()[:5]
    counts = {d: [ln.count(d) for ln in head] for d in (",", ";", "\t", "|")}
    best = max(counts, key=lambda d: (min(counts[d]) > 0, counts[d][0] if counts[d] else 0))
    return best if counts[best] and counts[best][0] else ","


def parse_csv(name: str, data: bytes, *, max_rows: int, sample_rows: int, tz: str, deadline: float) -> CsvResult:
    text, enc = decode(data)
    res = CsvResult(name=name, encoding=enc)
    if "\x00" in text:
        raise RejectedError("CSV_BINARY_CONTENT", "CSV ekinde ikili veri var")
    if "\ufffd" in text:
        res.warn("ENCODING_REPLACED")
    if not text.strip():
        res.warn("CSV_EMPTY")
        return res
    res.delimiter = _sniff(text[:20000])
    csv.field_size_limit(131_072)
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=res.delimiter)
    try:
        header = next(reader)
    except (StopIteration, csv.Error):
        res.warn("CSV_UNREADABLE")
        return res
    keys: list[str] = []
    for col in header[:200]:
        k = _LOOKUP.get(norm_key(col))
        if k and k not in keys:
            keys.append(k)
            res.mapped[col.strip()] = k
        else:
            keys.append(f"col:{col.strip()[:60] or len(keys) + 1}")
            res.unmapped.append(col.strip()[:60])
    res.columns = [c.strip()[:60] for c in header[:200]]
    if not res.mapped:
        # Başlık tanınmadı: ilk satır veri olabilir. Kolon adı bile maskelenmemiş veri sayılır.
        keys = [f"col:{i + 1}" for i in range(len(header[:200]))]
        res.columns, res.unmapped = keys[:], keys[:]
        res.warn("CSV_HEADER_UNRECOGNIZED")
    elif res.unmapped:
        res.warn("CSV_COLUMNS_MASKED", count=len(res.unmapped))

    counters: dict[str, Counter[str]] = {f: Counter() for f in _SUMMARY_FIELDS if f in keys}
    distinct: dict[str, set[str]] = {f: set() for f in ("src_ip", "dst_ip", "user", "host", "target_user") if f in keys}
    byte_fields = [f for f in ("bytes_sent", "bytes_received") if f in keys]
    invalid: Counter[str] = Counter()
    flows: dict[str, dict[str, int]] = {}
    pair_of: dict[str, tuple[str, str]] = {}
    seen: set[bytes] = set()

    def rows() -> Iterator[list[str]]:
        while True:
            try:
                yield next(reader)
            except StopIteration:
                return
            except csv.Error:
                res.malformed_rows += 1

    for lineno, row in enumerate(rows(), start=2):
        if not any(c.strip() for c in row):
            continue
        if res.row_count >= max_rows:
            res.truncated = True
            res.warn("CSV_ROW_LIMIT", limit=max_rows)
            break
        if res.row_count % 2000 == 0 and time.monotonic() > deadline:
            res.truncated = True
            res.warn("PARSE_TIME_LIMIT", rows=res.row_count)
            break
        if len(row) != len(header):
            res.malformed_rows += 1
        res.row_count += 1
        rec = dict(zip(keys, (c.strip() for c in row), strict=False))
        digest = hashlib.sha256("\x1f".join(row).encode()).digest()[:16]
        sid = rec.get("session_id")
        is_dup = digest in seen
        seen.add(digest)
        if is_dup:
            res.duplicate_rows += 1
        if t := rec.get("timestamp"):
            if dt := parse_time(t, tz):
                res.first_time = min(filter(None, (res.first_time, dt)))
                res.last_time = max(filter(None, (res.last_time, dt)))
            else:
                invalid["timestamp"] += 1
        flow_key = f"s:{sid}" if sid else f"r:{lineno}"
        if byte_fields and not (is_dup and not sid):
            f = flows.setdefault(flow_key, {})
            for b in byte_fields:
                if (v := parse_bytes(rec.get(b, ""))) is None:
                    invalid[b] += 1
                else:
                    f[b] = max(f.get(b, 0), v)
            pair_of[flow_key] = (rec.get("src_ip", ""), rec.get("dst_ip", ""))
        if not is_dup:
            for k, c in counters.items():
                if rec.get(k):
                    c[rec[k][:200]] += 1
            for k, st in distinct.items():
                if rec.get(k):
                    st.add(rec[k].lower())
        if len(res.samples) < sample_rows and not is_dup:
            res.samples.append((lineno, {k: v[:2000] for k, v in rec.items()}))

    for b in byte_fields:
        vals = [f[b] for f in flows.values() if b in f]
        # Hiç geçerli satır yoksa toplam yazılmaz: arayüz "hesaplanamadı" gösterir.
        res.totals[b] = {
            "value": sum(vals) if vals else None,
            "valid_flows": len(vals),
            "invalid_rows": invalid[b],
            "complete": bool(vals) and not invalid[b] and not res.truncated,
        }
        if invalid[b]:
            res.warn("BYTES_UNPARSEABLE", field=b, count=invalid[b])
    if byte_fields:
        pairs: dict[tuple[str, str], Counter[str]] = {}
        for k, f in flows.items():
            pairs.setdefault(pair_of[k], Counter()).update({**f, "flows": 1})
        ranked = sorted(pairs.items(), key=lambda x: -(x[1]["bytes_sent"] + x[1]["bytes_received"]))[:5]
        res.top_flows = [
            {"src_ip": p[0], "dst_ip": p[1], "flows": c["flows"], **{b: c.get(b) for b in byte_fields}}
            for p, c in ranked
            if p != ("", "")
        ]
    if invalid["timestamp"]:
        res.warn("TIMESTAMP_UNPARSEABLE", count=invalid["timestamp"])
    if res.malformed_rows:
        res.warn("CSV_MALFORMED_ROWS", count=res.malformed_rows)
    if res.row_count > len(res.samples):
        res.warn("ROWS_SAMPLED", shown=len(res.samples), total=res.row_count)
    res.top = {k: c.most_common(5) for k, c in counters.items() if c}
    res.distinct = {k: len(v) for k, v in distinct.items() if v}
    return res
