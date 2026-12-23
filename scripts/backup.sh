#!/usr/bin/env bash
# Encrypted backup script for VaultShare.
# IMPORTANT: Back up `secrets/master_keyset.json` SEPARATELY in a password manager / KMS / offline vault.
# Never store the master key in the same archive as the database dump and encrypted blobs!

set -euo pipefail

BACKUP_DIR="${1:-./backups}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${BACKUP_DIR}/vaultshare_${TIMESTAMP}"
mkdir -p "${OUT_DIR}"

echo "[1/3] Dumping PostgreSQL database..."
docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' \
  > "${OUT_DIR}/database.pgdump"

echo "[2/3] Archiving already-encrypted file blobs..."
docker run --rm \
  -v vaultshare_encrypted_data:/data/encrypted:ro \
  -v "$(cd "${OUT_DIR}" && pwd)":/backup \
  alpine:3.21 tar czf /backup/encrypted_blobs.tar.gz -C /data/encrypted .

echo "[3/3] Encrypting backup bundle with passphrase (AES-256-CBC + PBKDF2)..."
tar czf - -C "${OUT_DIR}" database.pgdump encrypted_blobs.tar.gz \
  | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -out "${BACKUP_DIR}/vaultshare_${TIMESTAMP}.tar.gz.enc"

rm -rf "${OUT_DIR}"
chmod 600 "${BACKUP_DIR}/vaultshare_${TIMESTAMP}.tar.gz.enc"

echo "Encrypted backup created: ${BACKUP_DIR}/vaultshare_${TIMESTAMP}.tar.gz.enc"
echo "REMINDER: Back up secrets/master_keyset.json SEPARATELY!"
