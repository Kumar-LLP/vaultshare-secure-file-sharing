"""VaultShare FastAPI application entrypoint."""

from __future__ import annotations

import asyncio
import logging
import re
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from redis.asyncio import from_url as redis_from_url
from sqlalchemy import select, text

from app.api.v1.admin import router as admin_router
from app.api.v1.audit import router as audit_router
from app.api.v1.auth import router as auth_router
from app.api.v1.files import BlobDeleteError, _permanently_delete_file
from app.api.v1.files import router as files_router
from app.api.v1.links import router as links_router
from app.api.v1.notifications import router as notifications_router
from app.api.v1.teams import router as teams_router
from app.core.clamav import ping_clamav
from app.core.config import get_settings
from app.core.crypto import MasterKeyManager
from app.db.session import async_session_maker, engine
from app.models import FileRecord, FileStatus

settings = get_settings()
logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("vaultshare")

# Redact opaque share-link tokens and auth tokens from request paths/query strings before logging.
# Covers both path-style tokens (/s/<token>, /api/v1/public/links/<token>) and query-style
# tokens (/verify-email?token=..., /reset-password?token=...).
_SENSITIVE_PATH_RE = re.compile(
    r"(/api/v1/public/links/|/s/|/verify-email/|/reset-password/)([^/?#]+)"
)
_QUERY_TOKEN_RE = re.compile(r"([?&](?:token|code|otp|key|password)=)[^&#\s]+", re.IGNORECASE)


def redact_path(path: str) -> str:
    redacted = _SENSITIVE_PATH_RE.sub(r"\1[REDACTED]", path)
    return _QUERY_TOKEN_RE.sub(r"\1[REDACTED]", redacted)


async def _trash_purge_loop() -> None:
    """Background task that permanently deletes expired trashed files every hour."""
    while True:
        try:
            await asyncio.sleep(3600)
            now = datetime.now(timezone.utc)
            async with async_session_maker() as db:
                expired = (
                    await db.execute(
                        select(FileRecord).where(
                            FileRecord.status == FileStatus.AVAILABLE,
                            FileRecord.trashed_at.is_not(None),
                            FileRecord.purge_after.is_not(None),
                            FileRecord.purge_after <= now,
                        ).order_by(FileRecord.id).with_for_update(skip_locked=True)
                    )
                ).scalars().all()
                purged = 0
                for f in expired:
                    try:
                        await _permanently_delete_file(db, settings, f)
                        purged += 1
                    except BlobDeleteError as exc:
                        # Keep the file record for the next sweep so remaining blobs are retried.
                        logger.warning("Trash purge deferred for file %s: %s", f.id, exc)
                if expired:
                    await db.commit()
                    logger.info("Auto-purged %d of %d expired trashed file(s).", purged, len(expired))
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.warning("Trash purge loop error: %s", type(exc).__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.encrypted_storage_dir.mkdir(parents=True, exist_ok=True)
    app.state.master_key = MasterKeyManager.from_settings(
        settings.master_key_file, settings.master_key_json
    )
    app.state.redis = redis_from_url(settings.redis_url, decode_responses=True)
    purge_task = asyncio.create_task(_trash_purge_loop())
    logger.info(
        "VaultShare started (env=%s, kek_primary_id=%s, clamav=%s)",
        settings.environment,
        app.state.master_key.primary_key_id,
        settings.clamav_enabled,
    )
    try:
        yield
    finally:
        purge_task.cancel()
        await app.state.redis.aclose()
        await engine.dispose()


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_name,
        version="0.6.0",
        description="Zero-plaintext-on-disk, RBAC-enforced, encrypted file sharing platform.",
        docs_url="/api/docs" if settings.environment != "production" else None,
        redoc_url="/api/redoc" if settings.environment != "production" else None,
        openapi_url="/api/openapi.json" if settings.environment != "production" else None,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        expose_headers=["X-File-SHA256", "Retry-After", "X-Request-ID"],
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-CSRF-Token", "X-Upload-Id", "X-Requested-With"],
        max_age=600,
    )

    @app.middleware("http")
    async def security_headers_and_redacted_logging(request: Request, call_next):
        request_id = str(uuid.uuid4())
        start = time.perf_counter()
        response: Response = await call_next(request)
        duration_ms = round((time.perf_counter() - start) * 1000, 1)

        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if settings.cookie_secure:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )
        if not request.url.path.startswith("/api/docs") and not request.url.path.startswith("/api/redoc"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                "img-src 'self' data: blob:; "
                "style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; "
                "font-src 'self' data:; "
                "connect-src 'self'; "
                "frame-ancestors 'none'; "
                "base-uri 'self'; "
                "form-action 'self'"
            )

        logger.info(
            "req_id=%s method=%s path=%s status=%s ms=%s",
            request_id,
            request.method,
            redact_path(request.url.path),
            response.status_code,
            duration_ms,
        )
        return response

    @app.get("/api/v1/health", tags=["Health"])
    async def health() -> dict:
        return {"status": "ok", "service": "vaultshare-api"}

    @app.get("/api/v1/health/deep", tags=["Health"])
    async def health_deep(request: Request) -> dict:
        checks: dict[str, str] = {}
        try:
            async with async_session_maker() as db:
                await db.execute(text("SELECT 1"))
            checks["postgres"] = "ok"
        except Exception:
            checks["postgres"] = "error"

        try:
            pong = await request.app.state.redis.ping()
            checks["redis"] = "ok" if pong else "error"
        except Exception:
            checks["redis"] = "error"

        try:
            mk: MasterKeyManager = request.app.state.master_key
            ct = mk.encrypt_bytes(b"ok", b"health-check")
            pt = mk.decrypt_bytes(ct, b"health-check")
            checks["master_key"] = "ok" if pt == b"ok" else "error"
        except Exception:
            checks["master_key"] = "error"

        try:
            d = settings.encrypted_storage_dir
            checks["storage"] = "ok" if d.exists() and d.is_dir() else "error"
        except Exception:
            checks["storage"] = "error"

        if settings.clamav_enabled:
            alive = await ping_clamav(settings.clamav_host, settings.clamav_port)
            checks["clamav"] = "ok" if alive else "starting_or_unavailable"
        else:
            checks["clamav"] = "disabled"

        overall = (
            "ok"
            if all(checks[k] == "ok" for k in ("postgres", "redis", "master_key", "storage"))
            and checks["clamav"] in ("ok", "disabled")
            else "degraded"
        )
        return {"status": overall, "checks": checks}

    app.include_router(auth_router)
    app.include_router(admin_router)
    app.include_router(teams_router)
    app.include_router(audit_router)
    app.include_router(notifications_router)
    app.include_router(files_router)
    app.include_router(links_router)

    return app


app = create_app()
