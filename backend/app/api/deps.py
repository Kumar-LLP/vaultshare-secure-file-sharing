"""Authentication, CSRF, and deny-by-default RBAC FastAPI dependencies."""

from __future__ import annotations

import hmac
import ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request, status
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.crypto import MasterKeyManager, hash_token
from app.db.session import get_db
from app.models import SessionRecord, User, UserRole


@dataclass(frozen=True)
class AuthContext:
    user: User
    session: SessionRecord


# Only loopback / private-network peers (i.e. the Caddy container on the Docker
# network) are allowed to supply X-Real-IP. If the backend is ever exposed
# directly, spoofed X-Real-IP headers from public peers are ignored.
_TRUSTED_PROXY_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
)

# An admin whose session predates mandatory-TOTP promotion may only reach the
# endpoints needed to finish 2FA setup or sign out (avoids a 403 dead-end).
_ADMIN_TOTP_SETUP_PATHS = frozenset(
    {
        "/api/v1/auth/2fa/setup",
        "/api/v1/auth/2fa/confirm",
        "/api/v1/auth/me",
        "/api/v1/auth/logout",
        "/api/v1/auth/logout-all",
    }
)


def _is_trusted_proxy(host: str) -> bool:
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(addr in net for net in _TRUSTED_PROXY_NETS if addr.version == net.version)


def get_client_ip(request: Request) -> str:
    peer = request.client.host if request.client and request.client.host else None
    real_ip = request.headers.get("X-Real-IP")
    if real_ip and peer and _is_trusted_proxy(peer):
        try:
            return str(ipaddress.ip_address(real_ip.strip()))[:64]
        except ValueError:
            pass
    if peer:
        return peer[:64]
    return "unknown"


def get_master_key(request: Request) -> MasterKeyManager:
    return request.app.state.master_key


def get_redis(request: Request) -> Redis:
    return request.app.state.redis


async def get_current_auth(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> AuthContext:
    settings = get_settings()
    raw_token = request.cookies.get(settings.session_cookie_name)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    token_hash = hash_token(raw_token)
    now = datetime.now(timezone.utc)

    row = (
        await db.execute(
            select(SessionRecord, User)
            .join(User, User.id == SessionRecord.user_id)
            .where(SessionRecord.token_hash == token_hash)
        )
    ).first()

    if row is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    sess, user = row
    if sess.revoked_at is not None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired.")
    if sess.expires_at <= now:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired.")
    if sess.last_active_at + timedelta(minutes=settings.session_idle_minutes) <= now:
        sess.revoked_at = now
        await db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session timed out.")
    if not user.is_active:
        sess.revoked_at = now
        await db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account disabled.")

    # Verify CSRF double-submit header on all state-changing HTTP methods
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        csrf_cookie = request.cookies.get(settings.csrf_cookie_name, "")
        csrf_header = request.headers.get("X-CSRF-Token", "")
        if not csrf_cookie or not csrf_header:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CSRF token missing.",
            )
        if not hmac.compare_digest(csrf_cookie, csrf_header):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CSRF token mismatch.",
            )
        if not hmac.compare_digest(hash_token(csrf_header), sess.csrf_token_hash):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid CSRF token.",
            )

    # Admin accounts can never hold a working session without TOTP enabled.
    # Allow the setup/confirm/self/logout endpoints so a freshly promoted admin
    # can complete setup (or sign out) instead of being locked out of every route.
    if user.role == UserRole.ADMIN and not user.totp_enabled:
        if request.url.path not in _ADMIN_TOTP_SETUP_PATHS:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Two-factor authentication setup is required for administrators.",
            )

    # Update last_active_at (throttled to avoid writing on every rapid parallel GET)
    if (now - sess.last_active_at).total_seconds() >= 60:
        sess.last_active_at = now
        await db.commit()

    return AuthContext(user=user, session=sess)


def require_roles(*allowed: UserRole):
    """Deny-by-default server-side RBAC dependency."""
    allowed_set = set(allowed)

    async def _guard(auth: AuthContext = Depends(get_current_auth)) -> AuthContext:
        if auth.user.role not in allowed_set:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to perform this action.",
            )
        return auth

    return _guard
