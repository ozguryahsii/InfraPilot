import logging
import secrets

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.core import admin_routes, auth, copilot_auth, onedrive_auth
from app.core.config import get_settings
from app.core.db import get_db
from app.core.errors import ProcessingError
from app.core.logging import configure, event
from app.modules.soc import routes as soc

log = logging.getLogger("infrapilot.api")
MAX_BODY = 256 * 1024


def create_app() -> FastAPI:
    configure()
    s = get_settings()
    docs = s.app_env != "production"
    app = FastAPI(
        title="InfraPilot AI API",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if docs else None,
    )

    @app.middleware("http")
    async def guard(request: Request, call_next):  # noqa: ANN001, ANN202
        rid = secrets.token_hex(8)
        if int(request.headers.get("content-length") or 0) > MAX_BODY or (
            request.method not in ("GET", "HEAD", "OPTIONS") and "transfer-encoding" in request.headers
        ):
            return JSONResponse({"detail": "İstek çok büyük"}, 413)
        try:
            resp = await call_next(request)
        except Exception:
            log.exception("request_failed", extra={"fields": {"rid": rid, "path": request.url.path}})
            resp = JSONResponse({"detail": "Beklenmeyen hata", "request_id": rid}, 500)
        resp.headers.update(
            {
                "X-Request-ID": rid,
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "X-Frame-Options": "DENY",
                "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
            }
        )
        resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    app.add_middleware(TrustedHostMiddleware, allowed_hosts=s.allowed_host_list)

    @app.exception_handler(ProcessingError)
    async def on_processing(_: Request, e: ProcessingError) -> JSONResponse:
        return JSONResponse({"detail": e.message, "code": e.code}, 422)

    @app.exception_handler(RequestValidationError)
    async def on_validation(_: Request, e: RequestValidationError) -> JSONResponse:
        # Varsayılan yanıt girdiyi geri yansıtır; yalnız alan ve kural döner.
        errs = [{"field": ".".join(str(x) for x in i["loc"][1:]), "rule": i["type"]} for i in e.errors()]
        return JSONResponse({"detail": "Geçersiz istek", "errors": errs}, 422)

    @app.exception_handler(StarletteHTTPException)
    async def on_http(_: Request, e: StarletteHTTPException) -> JSONResponse:
        return JSONResponse(
            {"detail": e.detail} | ({"code": c} if (c := getattr(e, "code", None)) else {}),
            e.status_code,
            headers=e.headers,
        )

    @app.get("/api/health", tags=["platform"])
    def health(db: Session = Depends(get_db, scope="function")) -> dict[str, str]:
        db.execute(text("SELECT 1"))
        return {"status": "ok"}

    app.include_router(auth.router)
    app.include_router(soc.router)
    app.include_router(admin_routes.router)
    app.include_router(onedrive_auth.router)
    app.include_router(copilot_auth.router)
    event(log, "api_started", env=s.app_env, auth=s.auth_mode)
    return app


app = create_app()
