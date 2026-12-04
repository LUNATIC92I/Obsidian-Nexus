#!/usr/bin/env sh
# Point-in-time recovery of PostgreSQL from the continuous archive (services pitr-backup and postgres).
#   scripts/pitr-restore.sh --target "2026-12-04 10:30:00" --yes     state of the database at that UTC time
#   scripts/pitr-restore.sh --target latest --yes                     everything archived (after a disk loss)
#   add --from-offsite to fetch the archive from the off-site bucket first (when this host's copy is lost).
#   The bucket keeps one archive per database cluster (clusters/<system id>). With several, the one of
#   the cluster now running here is ignored (a rebuilt host's new, empty database); if more than one
#   remains, name it with --system-id.
# Run from the repository, with the same .env. The current data directory is kept in the archive volume
# (pre-restore-<time>.tar.gz) unless --no-safety-copy. Evidence objects and the API data volume are not
# rolled back; OpenSearch is rebuilt from the restored database.
set -eu
TARGET=""; YES=0; OFFSITE=0; SAFETY=1; SYSID=""
while [ $# -gt 0 ]; do
  case $1 in
    --target) TARGET=${2:?}; shift 2 ;;
    --yes) YES=1; shift ;;
    --from-offsite) OFFSITE=1; shift ;;
    --no-safety-copy) SAFETY=0; shift ;;
    --system-id) SYSID=${2:?}; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$TARGET" ] || { echo 'usage: scripts/pitr-restore.sh --target "YYYY-MM-DD HH:MM:SS" (UTC) | latest --yes' >&2; exit 2; }
[ "$YES" = 1 ] || { echo "this replaces the current database; add --yes to proceed" >&2; exit 2; }
if [ "$TARGET" = latest ]; then STAMP=99999999T999999Z
else
  echo "$TARGET" | grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}$' || { echo "target must be YYYY-MM-DD HH:MM:SS (UTC)" >&2; exit 2; }
  STAMP=$(echo "$TARGET" | tr -d ':-' | tr ' ' 'T')Z
fi
COMPOSE=${COMPOSE:-docker compose}
set -a; [ -f .env ] && . ./.env; set +a
PGUSER=${POSTGRES_USER:-onx}

echo "stopping the application and the database"
$COMPOSE stop nginx api worker pitr-backup pitr-offsite postgres >/dev/null

if [ "$OFFSITE" = 1 ]; then
  echo "fetching the archive from the off-site bucket"
  # the image has mc, bash and coreutils only
  $COMPOSE run --rm -T --no-deps -e SYSID="$SYSID" -v pgarchive:/restore --entrypoint /bin/bash pitr-offsite -c '
    set -eu
    mc alias set pitr "$PITR_S3_URL" "$PITR_S3_ACCESS_KEY" "$PITR_S3_SECRET_KEY" >/dev/null
    names() { mc ls "$1" | while read -r line; do n=${line##* }; echo "${n%/}"; done; }
    all=$(names "pitr/$PITR_S3_BUCKET/clusters/")
    current=$(cat /restore/SYSTEM_ID 2>/dev/null || true)
    if [ -z "$SYSID" ]; then
      candidates=()
      for c in $all; do [ "$c" = "$current" ] || candidates+=("$c"); done
      [ "$(echo $all | wc -w)" -eq 1 ] && candidates=($all)
      [ "${#candidates[@]}" -eq 1 ] && SYSID=${candidates[0]}
    fi
    if [ -z "$SYSID" ] || [[ " $(echo $all) " != *" $SYSID "* ]]; then
      echo "choose the archive with --system-id; in the bucket:" >&2
      for c in $all; do echo "  $c  newest base backup: $(names "pitr/$PITR_S3_BUCKET/clusters/$c/base/" | sort | tail -1)" >&2; done
      exit 1
    fi
    echo "  archive of database cluster $SYSID"
    # this host'"'"'s archive is replaced by the off-site one (the data directory is kept as a safety copy)
    rm -rf /restore/wal /restore/base && mkdir -p /restore/wal /restore/base
    mc mirror --quiet --overwrite "pitr/$PITR_S3_BUCKET/clusters/$SYSID" /restore >/dev/null
    echo "$SYSID" > /restore/SYSTEM_ID
    echo "  $(ls /restore/base | wc -l) base backups, $(ls /restore/wal | wc -l) WAL files"'
fi

echo "preparing the data directory from the last base backup before the target"
$COMPOSE run --rm -T --no-deps --user postgres -e STAMP="$STAMP" -e TARGET="$TARGET" -e SAFETY="$SAFETY" \
  --entrypoint /bin/sh postgres -c '
  set -eu
  D=/var/lib/postgresql/data
  base=$(ls -1 /archive/base | grep -E "^[0-9]{8}T[0-9]{6}Z$" | awk -v s="$STAMP" "\$0 < s" | sort | tail -1)
  [ -n "$base" ] || { echo "no base backup taken before the target" >&2; exit 1; }
  echo "  base backup $base"
  if [ "$SAFETY" = 1 ] && [ -f "$D/PG_VERSION" ]; then
    copy=/archive/pre-restore-$(date -u +%Y%m%dT%H%M%SZ).tar.gz
    tar -C "$D" -czf "$copy" . && echo "  previous data directory kept in the archive volume: $(basename "$copy")"
  fi
  find "$D" -mindepth 1 -delete
  tar -C "$D" -xzf "/archive/base/$base/base.tar.gz"
  chmod 0700 "$D"
  touch "$D/recovery.signal"
  {
    echo "restore_command = '\''test -f /archive/wal/%f.gz && gunzip -c /archive/wal/%f.gz > %p'\''"
    if [ "$TARGET" != latest ]; then
      echo "recovery_target_time = '\''$TARGET UTC'\''"
      echo "recovery_target_action = '\''promote'\''"
    fi
  } >> "$D/postgresql.auto.conf"'

echo "replaying the archived WAL"
$COMPOSE up -d postgres >/dev/null
i=0
until [ "$($COMPOSE exec -T postgres psql -U "$PGUSER" -d postgres -tAc 'select pg_is_in_recovery()' 2>/dev/null)" = f ]; do
  i=$((i + 1))
  if [ "$i" -gt 600 ] || [ -z "$($COMPOSE ps -q --status running postgres)" ]; then
    echo "recovery did not finish; PostgreSQL log:" >&2
    $COMPOSE logs --tail 30 postgres >&2
    exit 1
  fi
  sleep 2
done
$COMPOSE exec -T postgres psql -U "$PGUSER" -d postgres -qc "ALTER SYSTEM RESET restore_command" \
  -c "ALTER SYSTEM RESET recovery_target_time" -c "ALTER SYSTEM RESET recovery_target_action" -c "SELECT pg_reload_conf()" >/dev/null
echo "  recovered; database time line $($COMPOSE exec -T postgres psql -U "$PGUSER" -d postgres -tAc 'select timeline_id from pg_control_checkpoint()')"
# a new time line starts here: the next base backup is taken at once
$COMPOSE exec -T --user postgres postgres touch /archive/force-base-backup

echo "Redis: clearing the queue and rate-limit state"
$COMPOSE exec -T redis sh -c 'redis-cli -a "$REDIS_PASSWORD" --no-auth-warning FLUSHALL' >/dev/null
echo "starting the application"
$COMPOSE up -d --wait api worker nginx pitr-backup pitr-offsite >/dev/null
echo "rebuilding the OpenSearch mirror"
$COMPOSE exec -T api python -m onx.manage reindex-events --reset | tail -1
echo "point-in-time recovery complete"
