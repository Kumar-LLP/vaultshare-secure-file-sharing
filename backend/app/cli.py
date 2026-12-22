"""Administrative CLI for VaultShare.

Run inside container:
    docker compose exec backend python -m app.cli <command>
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from sqlalchemy import text

from app.core.config import get_settings
from app.core.crypto import MasterKeyManager, generate_master_keyset_json, write_secret_file
from app.db.session import async_session_maker


def cmd_generate_master_key(args: argparse.Namespace) -> int:
    target = Path(args.output)
    if target.exists() and not args.force:
        print(f"Refusing to overwrite existing master key at {target}. Use --force only if you know what you're doing.")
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
                text("SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename")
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

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
