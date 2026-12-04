# PostgreSQL with continuous archiving for point-in-time recovery, rebuilt with Alpine security updates.
FROM postgres:16-alpine
RUN apk upgrade --no-cache
COPY --chmod=0755 pitr/archive-wal.sh /usr/local/bin/onx-archive-wal
COPY --chmod=0755 pitr/base-backup.sh /usr/local/bin/onx-base-backup
# the archive volume and the metrics directory start with these owners when Docker creates them
RUN mkdir -p /archive/wal /archive/base /textfile \
 && chown -R postgres:postgres /archive && chmod 0700 /archive \
 && chmod 1777 /textfile
