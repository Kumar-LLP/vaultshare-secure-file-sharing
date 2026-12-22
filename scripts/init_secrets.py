"""Generate local `.env` secrets and a Tink AES256_GCM master keyset safely.

Does NOT overwrite existing `.env` or `secrets/master_keyset.json` unless --force is passed.
Uses Docker (python:3.12-slim + tink) automatically if Tink isn't installed on the host.
"""

from __future__ import annotations

import argparse
import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = ROOT / ".env"
SECRETS_DIR = ROOT / "secrets"
MASTER_KEY_FILE = SECRETS_DIR / "master_keyset.json"


def make_env_content() -> str:
    db_pw = secrets.token_urlsafe(32)
    redis_pw = secrets.token_urlsafe(32)
    return f"""ENVIRONMENT=development
DEBUG=false
PUBLIC_BASE_URL=https://localhost
CORS_ORIGINS=https://localhost
HTTP_PORT=80
HTTPS_PORT=443
MAILPIT_UI_PORT=8025

POSTGRES_DB=vaultshare
POSTGRES_USER=vaultshare
POSTGRES_PASSWORD={db_pw}
DATABASE_URL=postgresql+psycopg://vaultshare:{db_pw}@postgres:5432/vaultshare

REDIS_PASSWORD={redis_pw}
REDIS_URL=redis://:{redis_pw}@redis:6379/0

MASTER_KEY_FILE=/run/secrets/master_keyset
ENCRYPTED_STORAGE_DIR=/data/encrypted

MAX_UPLOAD_BYTES=52428800
DEFAULT_USER_QUOTA_BYTES=524288000
MAX_LINK_EXPIRY_DAYS=30
TRASH_RETENTION_DAYS=30

CLAMAV_ENABLED=true
CLAMAV_HOST=clamav
CLAMAV_PORT=3310

SMTP_HOST=mailpit
SMTP_PORT=1025
SMTP_USER=
SMTP_PASSWORD=
SMTP_USE_TLS=false
SMTP_FROM=noreply@vaultshare.local

COOKIE_SECURE=true
COOKIE_SAMESITE=lax
SESSION_TTL_HOURS=24
SESSION_IDLE_MINUTES=60

LOGIN_MAX_ATTEMPTS=5
LOGIN_LOCKOUT_MINUTES=15
MASS_DOWNLOAD_THRESHOLD=15
MASS_DOWNLOAD_WINDOW_SECONDS=300
"""


def write_restricted(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def generate_tink_keyset() -> str:
    try:
        import io
        import tink
        from tink import aead, cleartext_keyset_handle

        aead.register()
        handle = tink.new_keyset_handle(aead.aead_key_templates.AES256_GCM)
        buf = io.StringIO()
        cleartext_keyset_handle.write(tink.JsonKeysetWriter(buf), handle)
        return buf.getvalue()
    except ImportError:
        # Generate using the official Tink package inside a temporary Python 3.12 container
        if not shutil.which("docker"):
            raise RuntimeError(
                "Neither `tink` nor `docker` is available to generate the master keyset."
            )
        script = (
            "import io, tink; from tink import aead, cleartext_keyset_handle; "
            "aead.register(); h = tink.new_keyset_handle(aead.aead_key_templates.AES256_GCM); "
            "b = io.StringIO(); cleartext_keyset_handle.write(tink.JsonKeysetWriter(b), h); "
            "print(b.getvalue(), end='')"
        )
        proc = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "python:3.12-slim",
                "sh",
                "-c",
                f"pip install --quiet --no-cache-dir tink==1.16.1 >/dev/null && python -c \"{script}\"",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        return proc.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--force", action="store_true", help="Overwrite existing .env / master key")
    args = parser.parse_args()

    if not ENV_FILE.exists() or args.force:
        write_restricted(ENV_FILE, make_env_content())
        print(f"Created {ENV_FILE}")
    else:
        print(f"Keeping existing {ENV_FILE}")

    if not MASTER_KEY_FILE.exists() or args.force:
        print("Generating Tink AES256_GCM master keyset...")
        keyset_json = generate_tink_keyset()
        write_restricted(MASTER_KEY_FILE, keyset_json)
        print(f"Created {MASTER_KEY_FILE}")
    else:
        print(f"Keeping existing {MASTER_KEY_FILE}")

    print("Secret initialization complete. Remember: NEVER commit .env or secrets/.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
