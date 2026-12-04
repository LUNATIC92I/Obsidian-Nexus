#!/bin/sh
# Off-site copy of the PostgreSQL archive (service pitr-offsite): mirrors base backups and WAL segments to
# an S3 bucket every ONX_PITR_SYNC_SECONDS. Nothing is deleted remotely: set the retention on the bucket
# (lifecycle rule, object lock), so that a wiped or corrupted host cannot erase the off-site copy.
set -u
: "${PITR_S3_URL:?}" "${PITR_S3_BUCKET:?}" "${PITR_S3_ACCESS_KEY:?}" "${PITR_S3_SECRET_KEY:?}"
PROM=/textfile/onx_pitr_offsite.prom
until mc alias set pitr "$PITR_S3_URL" "$PITR_S3_ACCESS_KEY" "$PITR_S3_SECRET_KEY" >/dev/null; do sleep 10; done
mc mb --ignore-existing "pitr/$PITR_S3_BUCKET" >/dev/null 2>&1 || true   # may be refused on a pre-created bucket
# one prefix per database cluster (written by pitr-backup): a rebuilt host starts a new cluster whose
# WAL file names repeat the old ones, and must not overwrite them
until [ -s /archive/SYSTEM_ID ]; do sleep 5; done
while true; do
  DEST="pitr/$PITR_S3_BUCKET/clusters/$(cat /archive/SYSTEM_ID)"   # read each time: a restore can change it
  [ "$DEST" = "${LAST:-}" ] || { echo "copying the archive to $PITR_S3_URL $DEST"; LAST=$DEST; }
  if mc mirror --quiet --overwrite --exclude "*.tmp" --exclude "*.partial/*" --exclude ".last_*" --exclude "pre-restore-*" /archive "$DEST" >/dev/null; then
    cat > "$PROM.tmp" <<METRICS
# HELP onx_pitr_offsite_last_success_timestamp_seconds End of the last complete copy of the archive to the off-site bucket.
# TYPE onx_pitr_offsite_last_success_timestamp_seconds gauge
onx_pitr_offsite_last_success_timestamp_seconds $(date +%s)
METRICS
    mv "$PROM.tmp" "$PROM"
  else
    echo "off-site copy failed; retrying in ${ONX_PITR_SYNC_SECONDS:-60} s" >&2
  fi
  sleep "${ONX_PITR_SYNC_SECONDS:-60}"
done
