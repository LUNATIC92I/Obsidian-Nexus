#!/usr/bin/env sh
# Backup of a Docker Compose deployment: PostgreSQL (custom-format dump), the evidence bucket, the API data
# volume, and a manifest with SHA-256 sums. OpenSearch is not backed up: it is rebuilt from PostgreSQL.
#   scripts/backup.sh /srv/backups            (run from the repository, with the stack running)
# Not in the backup: the .env file. Keep ONX_SECRETS_KEY separately; without it the stored connector
# credentials cannot be decrypted after a restore.
set -eu
DEST=${1:?usage: scripts/backup.sh <directory>}
COMPOSE=${COMPOSE:-docker compose}
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT="$DEST/onx-$STAMP"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
set -a; [ -f .env ] && . ./.env; set +a
PGUSER=${POSTGRES_USER:-onx}; PGDB=${POSTGRES_DB:-onx}; BUCKET=${ONX_S3_BUCKET:-onx-evidence}

echo "PostgreSQL ($PGDB)"
$COMPOSE exec -T postgres pg_dump -U "$PGUSER" -d "$PGDB" --format=custom --no-owner > "$OUT/postgres.dump"
$COMPOSE exec -T postgres psql -U "$PGUSER" -d "$PGDB" -tAc "select version_num from alembic_version" > "$OUT/schema-version"

echo "Evidence bucket ($BUCKET)"
mkdir -p "$OUT/objects"
# as root: the image's user cannot write to the backup directory, and mc mirror reports success anyway
$COMPOSE run --rm -T --no-deps --user 0 -v "$OUT/objects:/backup" --entrypoint /bin/sh minio-init -c \
  'mc alias set onx http://minio:9000 "$MINIO_ROOT_USER" "$MINIO_ROOT_PASSWORD" >/dev/null &&
   mc mirror --quiet "onx/$ONX_S3_BUCKET" /backup && mc ls -r --json "onx/$ONX_S3_BUCKET" > /backup/.listing.json'
expected=$(grep -c '"key"' "$OUT/objects/.listing.json" || true)
copied=$(find "$OUT/objects" -type f ! -name .listing.json | wc -l)
rm -f "$OUT/objects/.listing.json"
if [ "$expected" != "$copied" ]; then
  echo "evidence bucket: $copied of $expected objects copied; backup incomplete" >&2
  exit 1
fi
echo "  $copied objects"

echo "API data volume"
$COMPOSE run --rm -T --no-deps -v "$OUT:/backup" --user 0 --entrypoint /bin/sh api -c 'tar -C /app/data -czf /backup/apidata.tar.gz .'

(cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
BYTES=$(du -sk "$OUT" | cut -f1); BYTES=$((BYTES * 1024))
# exported as onx_backup_last_success_timestamp_seconds: the BackupStale alert fires when backups stop
$COMPOSE exec -T api python -m onx.manage record-backup --location "$OUT" --bytes "$BYTES" >/dev/null
echo "backup written to $OUT ($(du -sh "$OUT" | cut -f1)); schema $(cat "$OUT/schema-version")"
