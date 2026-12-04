#!/usr/bin/env sh
# Recovery on a new host after the loss of the old one, from the off-site bucket only.
#   1. On the new host: the repository, the same .env (ONX_SECRETS_KEY above all), docker compose up -d --wait.
#   2. scripts/disaster-recover.sh /srv/restore --yes
# It restores the newest complete backup (evidence, API data volume, database), then replays the
# database's continuous archive on top of it, up to the last WAL segment that reached the bucket.
set -eu
DIR=${1:?usage: scripts/disaster-recover.sh <work directory> --yes [--system-id ID]}
[ "${2:-}" = "--yes" ] || { echo "this replaces all data of this deployment; add --yes to proceed" >&2; exit 2; }
shift 2
echo "== fetching the newest complete backup"
BACKUP=$(scripts/fetch-backup.sh "$DIR")
echo "   $BACKUP"
echo "== restoring evidence, API data and the database dump"
scripts/restore.sh "$BACKUP" --yes
echo "== replaying the continuous archive up to its end"
scripts/pitr-restore.sh --target latest --from-offsite --no-safety-copy --yes "$@"
echo "== disaster recovery complete"
