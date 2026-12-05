#!/bin/sh
# Runs files/redis-ha.sh as the chart does (one server and one sentinel per "pod", pod DNS names on a Docker network),
# then checks failover: the primary is removed, a replica is promoted with the data, and the old primary rejoins
# as a replica of the new one.
set -eu
here="$(cd "$(dirname "$0")/.." && pwd)"
net=onx-redis-ha-test
pw=ci-redis-password
img=${REDIS_IMAGE:-redis:7-alpine}
env="-e SET_NAME=onx-redis -e DOMAIN=onx-redis-headless -e REPLICAS=3 -e MASTER_NAME=onx -e QUORUM=2 -e REDIS_PASSWORD=$pw"
cleanup() { for i in 0 1 2; do docker rm -f "rs-$i" "ss-$i" >/dev/null 2>&1 || true; done; docker network rm "$net" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
docker network create "$net" >/dev/null
pod() {
  docker rm -f "rs-$1" "ss-$1" >/dev/null 2>&1 || true
  # shellcheck disable=SC2086
  docker run -d --name "rs-$1" --hostname "onx-redis-$1" --network "$net" --network-alias "onx-redis-$1.onx-redis-headless" \
    $env -v "$here/files/redis-ha.sh:/s.sh:ro" "$img" sh /s.sh server >/dev/null
  # shellcheck disable=SC2086
  docker run -d --name "ss-$1" --network "container:rs-$1" -e "HOSTNAME=onx-redis-$1" $env -v "$here/files/redis-ha.sh:/s.sh:ro" "$img" sh /s.sh sentinel >/dev/null
}
rcli() { c=$1; shift; docker exec "$c" redis-cli --no-auth-warning -a "$pw" "$@"; }
primary() { rcli "$1" -p 26379 SENTINEL get-master-addr-by-name onx | head -n 1; }
for i in 0 1 2; do pod "$i"; sleep 2; done
sleep 10
[ "$(primary rs-1)" = "onx-redis-0.onx-redis-headless" ] || { echo "pod 0 is not the first primary"; exit 1; }
rcli rs-0 set onx:probe kept >/dev/null
sleep 2
docker rm -f rs-0 ss-0 >/dev/null
n=0
until p="$(primary rs-1)" && [ "$p" != "onx-redis-0.onx-redis-headless" ]; do n=$((n + 1)); [ "$n" -lt 60 ] || { echo "no failover"; exit 1; }; sleep 1; done
new="rs-${p#onx-redis-}"; new="${new%%.*}"
echo "failover to $p after about ${n}s"
[ "$(rcli "$new" get onx:probe)" = "kept" ] || { echo "data lost in failover"; exit 1; }
pod 0
sleep 10
docker logs rs-0 2>&1 | grep -q "starting as replica of $p" || { echo "old primary did not rejoin as a replica"; docker logs rs-0; exit 1; }
[ "$(rcli rs-0 get onx:probe)" = "kept" ] || { echo "rejoined replica has no data"; exit 1; }
echo "redis-ha: failover and rejoin ok"
