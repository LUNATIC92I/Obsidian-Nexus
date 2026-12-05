#!/bin/sh
# Redis with Sentinel, one Redis server and one sentinel per StatefulSet pod.
#   redis-ha.sh server    start Redis: primary when no sentinel knows one and this is pod 0, replica of the known primary otherwise
#   redis-ha.sh sentinel  start the sentinel watching the primary this pod's server replicates from (or itself)
# Environment: SET_NAME (StatefulSet name), DOMAIN (headless service domain), REPLICAS, MASTER_NAME, QUORUM, REDIS_PASSWORD.
set -eu

ME="$(hostname).${DOMAIN}"
ORDINAL="${HOSTNAME##*-}"
cli() { redis-cli --no-auth-warning -a "$REDIS_PASSWORD" "$@"; }

known_primary() {
  i=0
  while [ "$i" -lt "$REPLICAS" ]; do
    peer="${SET_NAME}-${i}.${DOMAIN}"
    if [ "$peer" != "$ME" ]; then
      addr="$(timeout 3 redis-cli --no-auth-warning -a "$REDIS_PASSWORD" -h "$peer" -p 26379 SENTINEL get-master-addr-by-name "$MASTER_NAME" 2>/dev/null | head -n 1 || true)"
      if [ -n "$addr" ] && ! echo "$addr" | grep -qi "err\|nil"; then
        echo "$addr"
        return 0
      fi
    fi
    i=$((i + 1))
  done
  return 1
}

case "${1:-}" in
  server)
    primary="$(known_primary || true)"
    if [ -z "$primary" ]; then
      if [ "$ORDINAL" = "0" ]; then primary="$ME"; else primary="${SET_NAME}-0.${DOMAIN}"; fi
    fi
    set -- redis-server --appendonly yes --appendfsync everysec --dir /data \
      --requirepass "$REDIS_PASSWORD" --masterauth "$REDIS_PASSWORD" \
      --replica-announce-ip "$ME" --replica-announce-port 6379
    if [ "$primary" != "$ME" ]; then
      echo "starting as replica of $primary"
      exec "$@" --replicaof "$primary" 6379
    fi
    echo "starting as primary"
    exec "$@"
    ;;
  sentinel)
    until cli -h 127.0.0.1 ping >/dev/null 2>&1; do sleep 1; done
    primary="$(known_primary || true)"
    if [ -z "$primary" ]; then
      primary="$(cli -h 127.0.0.1 info replication | sed -n 's/^master_host:\(.*\)\r*$/\1/p' | tr -d '\r')"
      [ -n "$primary" ] || primary="$ME"
    fi
    mkdir -p /sentinel
    cat > /sentinel/sentinel.conf <<EOF
port 26379
dir /sentinel
sentinel resolve-hostnames yes
sentinel announce-hostnames yes
sentinel announce-ip ${ME}
requirepass ${REDIS_PASSWORD}
sentinel sentinel-pass ${REDIS_PASSWORD}
sentinel monitor ${MASTER_NAME} ${primary} 6379 ${QUORUM}
sentinel auth-pass ${MASTER_NAME} ${REDIS_PASSWORD}
sentinel down-after-milliseconds ${MASTER_NAME} 5000
sentinel failover-timeout ${MASTER_NAME} 60000
sentinel parallel-syncs ${MASTER_NAME} 1
EOF
    echo "sentinel watching $primary"
    exec redis-sentinel /sentinel/sentinel.conf
    ;;
  *)
    echo "usage: $0 server|sentinel" >&2
    exit 2
    ;;
esac
