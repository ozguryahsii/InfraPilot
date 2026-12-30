"""Yapılandırılmış log. Yalnız olay adı ve izinli alanlar yazılır; son bir savunma olarak sır desenleri silinir."""

import json
import logging
import re
import sys

_SCRUB = re.compile(
    r"(?i)(authorization|cookie|set-cookie|x-api-key|api[_-]?key|token|password|parola|secret)(\W{1,4})(bearer\s+)?\S+"
    r"|https?://\S+\?\S+|eyJ[\w-]{8,}\.[\w-]+\.[\w-]*|[\w.+-]+@[\w-]+(?:\.[\w-]+)+"
)


def scrub(text: str) -> str:
    return _SCRUB.sub("[REDACTED]", text)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        out = {
            "ts": self.formatTime(record),
            "level": record.levelname,
            "logger": record.name,
            "msg": scrub(record.getMessage()),
        }
        out.update({k: scrub(str(v)) for k, v in getattr(record, "fields", {}).items()})
        if record.exc_info and record.exc_info[0]:
            # İstisna metni ham veri içerebilir: yalnız tür ve konum yazılır.
            tb = record.exc_info[2]
            while tb and tb.tb_next:
                tb = tb.tb_next
            where = f"{tb.tb_frame.f_code.co_filename}:{tb.tb_lineno}" if tb else "?"
            out["exc"] = f"{record.exc_info[0].__name__} @ {where}"
        return json.dumps(out, ensure_ascii=False)


def configure() -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
    # Bu kütüphaneler URL (ön yetkili indirme bağlantısı dahil) loglayabilir.
    for name in ("httpx", "httpx2", "httpcore", "httpcore2", "anthropic", "msal", "uvicorn.access"):
        logging.getLogger(name).setLevel(logging.WARNING)


def event(logger: logging.Logger, name: str, level: int = logging.INFO, **fields: object) -> None:
    logger.log(level, name, extra={"fields": fields})
