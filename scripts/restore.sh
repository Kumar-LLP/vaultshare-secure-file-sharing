#!/usr/bin/env bash
# Restore script for VaultShare encrypted backups.
# Usage: ./scripts/restore.sh ./backups/vaultshare_YYYYMMDDTHHMMSSZ.tar.gz.enc
# Requires secrets/master_keyset.json to already be restored separately!

set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <backup-file.tar.gz.enc>" >&2
  exit 1
fi

ARCHIVE="$1"
if [[ ! -f "${ARCHIVE}" ]]; then
  echo "Backup file not found: ${ARCHIVE}" >&2
  exit 1
fi

if [[ ! -f "./secrets/master_keyset.json" ]]; then
  echo "ERROR: ./secrets/master_keyset.json is missing. Restore the master key separately first!" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

echo "[1/3] Decrypting backup archive..."
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -in "${ARCHIVE}" | tar xzf - -C "${WORK_DIR}"

echo "[2/3] Restoring PostgreSQL database..."
docker compose exec -T postgres sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists' \
  < "${WORK_DIR}/database.pgdump"

echo "[3/3] Restoring encrypted file blobs..."
docker run --rm \
  -v vaultshare_encrypted_data:/data/encrypted \
  -v "${WORK_DIR}":/backup:ro \
  alpine:3.21 sh -c 'rm -rf /data/encrypted/* && tar xzf /backup/encrypted_blobs.tar.gz -C /data/encrypted'

echo "Restore complete. Verify with:"
echo "  docker compose exec backend python -m app.cli verify-setup"
echo "  docker compose exec backend python -m app.cli verify-audit-log"
