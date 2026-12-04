#!/usr/bin/env sh
# Downloads a complete backup from the off-site bucket (written by scripts/backup.sh), for scripts/restore.sh.
#   scripts/fetch-backup.sh /srv/restore              the newest one
#   scripts/fetch-backup.sh /srv/restore onx-20261204T103242Z
# Prints the local directory. Runs in the pitr-offsite image, with the off-site settings of .env.
set -eu
DEST=${1:?usage: scripts/fetch-backup.sh <directory> [backup name]}
NAME=${2:-}
COMPOSE=${COMPOSE:-docker compose}
set -a; [ -f .env ] && . ./.env; set +a
mkdir -p "$DEST"; DEST=$(cd "$DEST" && pwd)
$COMPOSE run --rm -T --no-deps --user 0 -e NAME="$NAME" -v "$DEST:/fetch" --entrypoint /bin/bash pitr-offsite -c '
  set -eu
  mc alias set pitr "$PITR_S3_URL" "$PITR_S3_ACCESS_KEY" "$PITR_S3_SECRET_KEY" >/dev/null
  if [ -z "$NAME" ]; then   # newest onx-<stamp> prefix (the image has mc and coreutils only)
    NAME=$(mc ls "pitr/$PITR_S3_BUCKET/complete/" | while read -r line; do n=${line##* }; n=${n%/}; [[ $n == onx-* ]] && echo "$n"; done | sort | tail -1)
  fi
  [ -n "$NAME" ] || { echo "no complete backup in the off-site bucket" >&2; exit 1; }
  mc mirror --quiet "pitr/$PITR_S3_BUCKET/complete/$NAME" "/fetch/$NAME" >/dev/null
  echo "$NAME" > /fetch/.fetched' >&2
NAME=$(cat "$DEST/.fetched"); rm -f "$DEST/.fetched"
(cd "$DEST/$NAME" && sha256sum -c --quiet SHA256SUMS) >&2
echo "$DEST/$NAME"
