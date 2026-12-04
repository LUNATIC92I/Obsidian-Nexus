#!/bin/sh
# archive_command: onx-archive-wal %p %f. Copies one WAL segment to the archive, compressed, and succeeds
# only once it is safely written. A segment already archived with the same content counts as success
# (PostgreSQL retries after a crash); different content is refused, so an archive is never overwritten.
set -eu
src=$1; name=$2; dir=/archive/wal; dst="$dir/$name.gz"
if [ -f "$dst" ]; then
  gunzip -c "$dst" | cmp -s - "$src" && exit 0
  echo "onx-archive-wal: $dst exists with different content" >&2
  exit 1
fi
gzip -1 -c "$src" > "$dst.tmp"
sync "$dst.tmp" 2>/dev/null || sync
mv "$dst.tmp" "$dst"
