#!/usr/bin/env sh
# Restores a backup made by scripts/backup.sh into a Docker Compose deployment, then rebuilds the OpenSearch
# mirror. It REPLACES the database, the evidence bucket's content and the API data volume.
#   scripts/restore.sh /srv/backups/onx-20261204T093000Z --yes
# Use the same ONX_SECRETS_KEY as the backed-up deployment (connector credentials are encrypted with it).
# The bucket has object lock: objects that already exist under retention cannot be overwritten, so restore
# into a new deployment (empty volumes) or an empty bucket.
set -eu
SRC=${1:?usage: scripts/restore.sh <backup directory> --yes}
[ "${2:-}" = "--yes" ] || { echo "this replaces the current data; add --yes to proceed" >&2; exit 2; }
SRC=$(cd "$SRC" && pwd)
COMPOSE=${COMPOSE:-docker compose}
set -a; [ -f .env ] && . ./.env; set +a
PGUSER=${POSTGRES_USER:-onx}; PGDB=${POSTGRES_DB:-onx}

echo "checking the backup"
(cd "$SRC" && sha256sum -c --quiet SHA256SUMS)

echo "stopping the application (data services keep running)"
$COMPOSE stop nginx api worker >/dev/null
$COMPOSE up -d --wait postgres redis minio >/dev/null

echo "PostgreSQL"
$COMPOSE exec -T postgres psql -U "$PGUSER" -d postgres -qc "DROP DATABASE IF EXISTS \"$PGDB\" WITH (FORCE)" -c "CREATE DATABASE \"$PGDB\" OWNER \"$PGUSER\""
$COMPOSE exec -T postgres pg_restore -U "$PGUSER" -d "$PGDB" --no-owner --exit-on-error < "$SRC/postgres.dump"

echo "Evidence bucket"
$COMPOSE run --rm -T --no-deps -v "$SRC/objects:/backup:ro" --entrypoint /bin/sh minio-init -c \
  'mc alias set onx http://minio:9000 "$MINIO_ROOT_USER" "$MINIO_ROOT_PASSWORD" >/dev/null &&
   mc mb --ignore-existing --with-lock "onx/$ONX_S3_BUCKET" >/dev/null && mc mirror --quiet /backup "onx/$ONX_S3_BUCKET" >/dev/null'

echo "API data volume"
# as the image's user, which owns the volume (the service runs without capabilities: root could not chown)
$COMPOSE run --rm -T --no-deps -v "$SRC:/backup:ro" --entrypoint /bin/sh api -c \
  'find /app/data -mindepth 1 -delete && tar -C /app/data --no-same-owner -mxzf /backup/apidata.tar.gz'

echo "Redis: clearing sessions' rate-limit and queue state from the replaced deployment"
$COMPOSE exec -T redis sh -c 'redis-cli -a "$REDIS_PASSWORD" --no-auth-warning FLUSHALL' >/dev/null

echo "starting the application (migrations run if the backup is from an older version)"
$COMPOSE up -d --wait api worker nginx >/dev/null
echo "rebuilding the OpenSearch mirror"
$COMPOSE exec -T api python -m onx.manage reindex-events | tail -1
echo "restore complete"
