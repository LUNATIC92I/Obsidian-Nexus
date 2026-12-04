#!/bin/sh
# Continuous backup companion (service pitr-backup). Takes a compressed base backup when the last one is
# older than ONX_PITR_BASE_INTERVAL_HOURS, keeps ONX_PITR_KEEP of them, removes the WAL segments that no
# kept base backup needs, and writes its status for Prometheus (node-exporter textfile collector).
# The WAL itself is archived by PostgreSQL (archive_command), every ONX_PITR_ARCHIVE_TIMEOUT seconds at most.
set -u
BASE=/archive/base; WAL=/archive/wal; PROM=/textfile/onx_pitr.prom
INTERVAL=$(( ${ONX_PITR_BASE_INTERVAL_HOURS:-24} * 3600 ))
KEEP=${ONX_PITR_KEEP:-7}
PGUSER=${POSTGRES_USER:-onx}

metrics() {  # status (1 ok, 0 failed)
  last=$(cat "$BASE/.last_success" 2>/dev/null || echo 0)
  size=$(cat "$BASE/.last_size" 2>/dev/null || echo 0)
  count=$(find "$BASE" -mindepth 1 -maxdepth 1 -type d ! -name '*.partial' | wc -l)
  wal=$(find "$WAL" -name '*.gz' | wc -l)
  cat > "$PROM.tmp" <<METRICS
# HELP onx_pitr_base_backup_last_success_timestamp_seconds End of the last successful PostgreSQL base backup.
# TYPE onx_pitr_base_backup_last_success_timestamp_seconds gauge
onx_pitr_base_backup_last_success_timestamp_seconds $last
# HELP onx_pitr_base_backup_last_status 1 when the last base backup attempt succeeded.
# TYPE onx_pitr_base_backup_last_status gauge
onx_pitr_base_backup_last_status $1
# HELP onx_pitr_base_backup_last_size_bytes Size of the last base backup.
# TYPE onx_pitr_base_backup_last_size_bytes gauge
onx_pitr_base_backup_last_size_bytes $size
# HELP onx_pitr_base_backups Base backups kept in the archive.
# TYPE onx_pitr_base_backups gauge
onx_pitr_base_backups $count
# HELP onx_pitr_wal_segments WAL segments kept in the archive.
# TYPE onx_pitr_wal_segments gauge
onx_pitr_wal_segments $wal
METRICS
  mv "$PROM.tmp" "$PROM"
}

backup() {
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  dir="$BASE/$stamp"
  echo "base backup $stamp"
  # -X none: the WAL needed to make it consistent is in the archive; pg_basebackup waits until it is archived
  if ! pg_basebackup -h /var/run/postgresql -U "$PGUSER" -D "$dir.partial" -Ft -z -X none -c fast --no-password; then
    rm -rf "$dir.partial"; echo "base backup $stamp FAILED" >&2; return 1
  fi
  mv "$dir.partial" "$dir"
  date +%s > "$BASE/.last_success"
  du -sk "$dir" | awk '{print $1 * 1024}' > "$BASE/.last_size"
  echo "base backup $stamp done ($(du -sh "$dir" | cut -f1))"
  prune
}

prune() {
  # keep the newest $KEEP base backups, then the WAL from the oldest kept one onwards
  find "$BASE" -mindepth 1 -maxdepth 1 -type d ! -name '*.partial' | sort -r | tail -n +$((KEEP + 1)) | while read -r old; do
    echo "removing base backup $(basename "$old")"; rm -rf "$old"
  done
  oldest=$(find "$BASE" -mindepth 1 -maxdepth 1 -type d ! -name '*.partial' | sort | head -1)
  [ -n "$oldest" ] || return 0
  first=$(tar -xzOf "$oldest/base.tar.gz" backup_label | sed -n 's/^START WAL LOCATION: .*(file \([0-9A-F]*\))$/\1/p')
  [ -n "$first" ] && pg_archivecleanup -x .gz "$WAL" "$first"
}

until pg_isready -q -h /var/run/postgresql -U "$PGUSER"; do sleep 5; done
# The archive belongs to this database cluster: the off-site copy is kept under its system identifier,
# so that a new cluster (a rebuilt host) never overwrites the WAL of the one it replaces.
until sid=$(psql -h /var/run/postgresql -U "$PGUSER" -d postgres -tAc "select system_identifier from pg_control_system()") && [ -n "$sid" ]; do sleep 5; done
echo "$sid" > /archive/SYSTEM_ID
rm -rf "$BASE"/*.partial
while true; do
  last=$(cat "$BASE/.last_success" 2>/dev/null || echo 0)
  if [ -f /archive/force-base-backup ] || [ $(( $(date +%s) - last )) -ge "$INTERVAL" ]; then
    if backup; then rm -f /archive/force-base-backup; metrics 1; sleep 300; else metrics 0; sleep 900; fi
  else
    metrics 1; sleep 300
  fi
done
