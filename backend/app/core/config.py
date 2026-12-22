from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # App
    app_name: str = "VaultShare Secure File Sharing"
    environment: str = "development"  # development | production | testing
    debug: bool = False
    public_base_url: str = "https://localhost"
    cors_origins: str = "https://localhost"

    # Database & Redis
    database_url: str = "postgresql+psycopg://vaultshare:vaultshare_dev@postgres:5432/vaultshare"
    redis_url: str = "redis://redis:6379/0"

    # Storage & Master Key (KEK)
    encrypted_storage_dir: Path = Path("/data/encrypted")
    master_key_file: Path | None = Path("/run/secrets/master_keyset")
    master_key_json: str | None = None  # optional env fallback for tests/CI

    # Upload & Link Policy
    max_upload_bytes: int = Field(default=50 * 1024 * 1024, gt=0)  # 50 MB
    default_user_quota_bytes: int = Field(default=500 * 1024 * 1024, gt=0)  # 500 MB
    max_link_expiry_days: int = Field(default=30, ge=1, le=90)
    trash_retention_days: int = Field(default=30, ge=1, le=365)

    # ClamAV
    clamav_enabled: bool = True
    clamav_host: str = "clamav"
    clamav_port: int = 3310
    clamav_timeout_seconds: float = 30.0

    # Mail (Mailpit in dev)
    smtp_host: str = "mailpit"
    smtp_port: int = 1025
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_use_tls: bool = False
    smtp_from: str = "noreply@vaultshare.local"

    # Cookies / Sessions
    session_cookie_name: str = "vs_session"
    csrf_cookie_name: str = "vs_csrf"
    cookie_secure: bool = True
    cookie_samesite: str = "lax"
    session_ttl_hours: int = 24
    session_idle_minutes: int = 60

    # Brute force & alerts
    login_max_attempts: int = 5
    login_lockout_minutes: int = 15
    mass_download_threshold: int = 15
    mass_download_window_seconds: int = 300

    # Optional log redaction salt
    log_level: str = "INFO"

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
