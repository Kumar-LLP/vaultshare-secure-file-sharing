"""Administrative CLI for VaultShare.

Run inside container:
    docker compose exec backend python -m app.cli <command>
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select, text

from app.core.config import get_settings
from app.core.crypto import MasterKeyManager, generate_master_keyset_json, write_secret_file
from app.core.security import hash_password, validate_password_policy
from app.db.session import async_session_maker
from app.models import User, UserRole
from app.services.audit import record_audit, verify_audit_chain


def cmd_generate_master_key(args: argparse.Namespace) -> int:
    target = Path(args.output)
    if target.exists() and not args.force:
        print(
            f"Refusing to overwrite existing master key at {target}. "
            "Use --force only if you know what you're doing."
        )
        return 1
    keyset_json = generate_master_keyset_json()
    write_secret_file(target, keyset_json)
    print(f"Generated Tink AES256_GCM master keyset at {target}")
    return 0


async def _db_check() -> int:
    async with async_session_maker() as session:
        ver = (await session.execute(text("SHOW server_version"))).scalar_one()
        tables = (
            await session.execute(
                text(
                    "SELECT tablename FROM pg_tables "
                    "WHERE schemaname = 'public' ORDER BY tablename"
                )
            )
        ).scalars().all()
        print(f"PostgreSQL {ver} connected. Tables ({len(tables)}): {', '.join(tables)}")
    return 0


def cmd_db_check(_: argparse.Namespace) -> int:
    return asyncio.run(_db_check())


def cmd_verify_setup(_: argparse.Namespace) -> int:
    settings = get_settings()
    mk = MasterKeyManager.from_settings(settings.master_key_file, settings.master_key_json)
    ct = mk.encrypt_bytes(b"vaultshare-verify", b"setup-aad")
    assert mk.decrypt_bytes(ct, b"setup-aad") == b"vaultshare-verify"
    print(f"Master key OK (primary_key_id={mk.primary_key_id})")
    print(f"Encrypted storage dir: {settings.encrypted_storage_dir}")
    return asyncio.run(_db_check())


async def _create_admin(email: str, full_name: str, password: str) -> int:
    norm_email = email.strip().lower()
    errors = validate_password_policy(password, email=norm_email, full_name=full_name)
    if errors:
        print("Password rejected:", " ".join(errors), file=sys.stderr)
        return 1

    settings = get_settings()
    async with async_session_maker() as db:
        existing = (
            await db.execute(select(User).where(User.email == norm_email))
        ).scalar_one_or_none()
        if existing is not None:
            print(f"User {norm_email} already exists.", file=sys.stderr)
            return 1

        now = datetime.now(timezone.utc)
        user = User(
            id=uuid.uuid4(),
            email=norm_email,
            full_name=full_name.strip(),
            password_hash=hash_password(password),
            role=UserRole.ADMIN,
            is_active=True,
            email_verified_at=now,
            storage_quota_bytes=settings.default_user_quota_bytes,
            password_changed_at=now,
            totp_enabled=False,  # Mandatory setup enforced on first Admin login
        )
        db.add(user)
        await db.flush()
        await record_audit(
            db,
            action="admin.bootstrap_created",
            result="success",
            actor_id=user.id,
            actor_email=norm_email,
            resource_type="user",
            resource_id=str(user.id),
            details={"source": "cli"},
        )
        await db.commit()
        print(
            f"Admin account created: {norm_email} (id={user.id}). "
            "TOTP 2FA setup will be required on first login."
        )
    return 0


def cmd_create_admin(args: argparse.Namespace) -> int:
    if args.password_stdin:
        pw = sys.stdin.readline().rstrip("\r\n")
    else:
        pw = getpass.getpass("Admin password (min 12 chars): ")
        confirm = getpass.getpass("Confirm admin password: ")
        if pw != confirm:
            print("Passwords do not match.", file=sys.stderr)
            return 1
    return asyncio.run(_create_admin(args.email, args.name, pw))


async def _verify_audit_log() -> int:
    async with async_session_maker() as db:
        result = await verify_audit_chain(db)
        print(result)
        return 0 if result["valid"] else 2


def cmd_verify_audit_log(_: argparse.Namespace) -> int:
    return asyncio.run(_verify_audit_log())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vaultshare-cli")
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("generate-master-key", help="Generate a new Tink AES256_GCM master keyset")
    p_gen.add_argument("--output", required=True, help="Output path for keyset JSON")
    p_gen.add_argument("--force", action="store_true", help="Overwrite existing file")
    p_gen.set_defaults(func=cmd_generate_master_key)

    p_db = sub.add_parser("db-check", help="Verify PostgreSQL connectivity and list tables")
    p_db.set_defaults(func=cmd_db_check)

    p_ver = sub.add_parser("verify-setup", help="Verify master key, storage dir, and database")
    p_ver.set_defaults(func=cmd_verify_setup)

    p_adm = sub.add_parser("create-admin", help="Create an administrator account securely")
    p_adm.add_argument("--email", required=True)
    p_adm.add_argument("--name", required=True)
    p_adm.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read password from stdin (useful for automation without exposing it in process args)",
    )
    p_adm.set_defaults(func=cmd_create_admin)

    p_aud = sub.add_parser("verify-audit-log", help="Verify the SHA-256 hash chain of audit logs")
    p_aud.set_defaults(func=cmd_verify_audit_log)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
