#!/usr/bin/env bash
# OBSIDIAN NEXUS: installation in one command (Docker Compose).
#
#   ./install.sh                     install or update, then start
#   ./install.sh --demo              same, with the demonstration dataset (records flagged DEMO)
#   ./install.sh --domain onx.corp.example --https-port 8443
#   ./install.sh --no-build          use images already built or loaded (offline hosts)
#   ./install.sh --status | --stop | --start | --logs | --uninstall
#
# Run from anywhere: outside a checkout, the script clones the repository first.
# What it does: checks the prerequisites, writes .env with random secrets (only when .env does not
# exist yet), creates a self-signed TLS certificate, builds and starts the stack, waits until the API
# is healthy, protects the audit log in the database, and prints the address and first password.
set -euo pipefail

REPO_URL="${ONX_REPO_URL:-https://github.com/lunatic92i/obsidian-nexus.git}"
REPO_BRANCH="${ONX_REPO_BRANCH:-ccr-24911bf7-8qz64g}"
DEMO=false
BUILD=--build
DOMAIN=localhost
HTTP_PORT=""
HTTPS_PORT=""
ACTION=install
ORIG_ARGS=("$@")

if [ -t 1 ]; then B=$'\e[1m'; C=$'\e[36m'; O=$'\e[33m'; R=$'\e[31m'; G=$'\e[32m'; N=$'\e[0m'; else B= C= O= R= G= N=; fi
step() { printf '%s==>%s %s\n' "$C$B" "$N" "$*"; }
warn() { printf '%s!%s %s\n' "$O$B" "$N" "$*" >&2; }
die() { printf '%sx%s %s\n' "$R$B" "$N" "$*" >&2; exit 1; }

usage() { sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

while [ $# -gt 0 ]; do
  case "$1" in
    --demo) DEMO=true ;;
    --no-build) BUILD="" ;;
    --domain) DOMAIN="${2:?--domain needs a name}"; shift ;;
    --http-port) HTTP_PORT="${2:?--http-port needs a number}"; shift ;;
    --https-port) HTTPS_PORT="${2:?--https-port needs a number}"; shift ;;
    --status) ACTION=status ;;
    --stop) ACTION=stop ;;
    --start) ACTION=start ;;
    --logs) ACTION=logs ;;
    --uninstall) ACTION=uninstall ;;
    -h|--help) usage ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
  shift
done

# ---------------------------------------------------------------------------- locate or fetch the code
here="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"
if [ -n "$here" ] && [ -f "$here/docker-compose.yml" ] && [ -f "$here/.env.example" ]; then
  cd "$here"
elif [ -f docker-compose.yml ] && [ -f .env.example ]; then
  :
else
  command -v git >/dev/null || die "git is required to download ONX (https://git-scm.com/downloads)"
  if [ -d obsidian-nexus/.git ]; then
    step "Updating ./obsidian-nexus"
    git -C obsidian-nexus pull --ff-only
  else
    step "Downloading ONX into ./obsidian-nexus"
    git clone --depth 1 -b "$REPO_BRANCH" "$REPO_URL" obsidian-nexus
  fi
  cd obsidian-nexus
  exec bash ./install.sh ${ORIG_ARGS[@]+"${ORIG_ARGS[@]}"}
fi

# ---------------------------------------------------------------------------- prerequisites
command -v docker >/dev/null || die "Docker is required: https://docs.docker.com/engine/install/"
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is required (the 'docker compose' command)"
docker info >/dev/null 2>&1 || die "Docker is installed but not reachable: start it, or add your user to the 'docker' group (then log in again)"
DC=(docker compose)

case "$ACTION" in
  status) "${DC[@]}" ps; exit 0 ;;
  stop) "${DC[@]}" stop; exit 0 ;;
  start) "${DC[@]}" up -d; exit 0 ;;
  logs) "${DC[@]}" logs -f --tail 100 api worker; exit 0 ;;
  uninstall)
    printf 'This deletes the ONX containers AND all their data (database, events, evidence). Type "delete" to confirm: '
    read -r answer
    [ "$answer" = delete ] || die "cancelled"
    "${DC[@]}" down -v --remove-orphans
    echo "Removed. .env and the certificate are kept; delete them by hand if you no longer need them."
    exit 0 ;;
esac

command -v openssl >/dev/null || die "openssl is required (package 'openssl')"
command -v curl >/dev/null || die "curl is required (package 'curl')"

mem_kb=$(awk '/MemTotal/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)
if [ "${mem_kb:-0}" -gt 0 ] && [ "$mem_kb" -lt 5800000 ]; then
  warn "this machine has $((mem_kb / 1024)) MB of RAM; ONX needs about 6 GB (OpenSearch alone takes 1 GB)"
fi

# OpenSearch needs vm.max_map_count >= 262144 on Linux hosts
if [ -r /proc/sys/vm/max_map_count ] && [ "$(cat /proc/sys/vm/max_map_count)" -lt 262144 ]; then
  step "Raising vm.max_map_count to 262144 (needed by OpenSearch)"
  SUDO=""; [ "$(id -u)" -eq 0 ] || SUDO=sudo
  if $SUDO sysctl -qw vm.max_map_count=262144; then
    echo "vm.max_map_count=262144" | $SUDO tee /etc/sysctl.d/99-onx.conf >/dev/null || true
  else
    die "could not set vm.max_map_count; run: sudo sysctl -w vm.max_map_count=262144"
  fi
fi

# ---------------------------------------------------------------------------- configuration
rand() { openssl rand -base64 "$1" | tr '+/' '-_' | tr -d '=\n'; }
fernet() { openssl rand -base64 32 | tr '+/' '-_' | tr -d '\n'; }
setenv() {  # setenv KEY VALUE: replace the line KEY=... in .env (values never contain '|')
  if grep -q "^$1=" .env; then sed -i.bak "s|^$1=.*|$1=$2|" .env && rm -f .env.bak; else echo "$1=$2" >> .env; fi
}
getenv() { sed -n "s/^$1=//p" .env | tail -n 1; }

if [ ! -f .env ]; then
  step "Writing .env with random secrets"
  cp .env.example .env
  chmod 600 .env
  setenv ONX_SECRET_KEY "$(rand 48)"
  setenv ONX_SECRETS_KEY "$(fernet)"
  setenv POSTGRES_PASSWORD "$(rand 24)"
  setenv REDIS_PASSWORD "$(rand 24)"
  setenv MINIO_ROOT_PASSWORD "$(rand 24)"
  setenv ONX_BOOTSTRAP_ADMIN_PASSWORD "Onx-$(rand 12)-9a!"
  if [ "$DEMO" = true ]; then
    setenv ONX_ENV demo
    setenv ONX_LOAD_DEMO_DATA true
  fi
  FRESH=true
else
  step "Keeping the existing .env (delete it to start from new secrets)"
  grep -q "change-me" .env && die ".env still contains 'change-me' values: replace them, or delete .env and run again"
  if [ "$DEMO" = true ] && [ "$(getenv ONX_LOAD_DEMO_DATA)" != true ]; then
    warn "--demo ignored: this installation was created without demonstration data"
  fi
  FRESH=false
fi
[ -n "$HTTP_PORT" ] && setenv ONX_HTTP_PORT "$HTTP_PORT"
[ -n "$HTTPS_PORT" ] && setenv ONX_HTTPS_PORT "$HTTPS_PORT"
HTTPS_PORT="$(getenv ONX_HTTPS_PORT)"; HTTPS_PORT="${HTTPS_PORT:-443}"
HTTP_PORT="$(getenv ONX_HTTP_PORT)"; HTTP_PORT="${HTTP_PORT:-80}"
URL="https://$DOMAIN"; [ "$HTTPS_PORT" = 443 ] || URL="$URL:$HTTPS_PORT"
if [ "$FRESH" = true ] || [ "$(getenv ONX_PUBLIC_URL)" = "https://localhost" ]; then setenv ONX_PUBLIC_URL "$URL"; fi

# ports already taken by something other than ONX
if ! "${DC[@]}" ps -q nginx 2>/dev/null | grep -q .; then
  for p in "$HTTP_PORT" "$HTTPS_PORT"; do
    if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then
      die "port $p is already in use; choose others, e.g. ./install.sh --http-port 8080 --https-port 8443"
    fi
  done
fi

if [ ! -f infrastructure/nginx/certs/onx.crt ]; then
  step "Creating a self-signed TLS certificate for $DOMAIN"
  sh scripts/gen-certs.sh "$DOMAIN" >/dev/null 2>&1 || die "certificate creation failed (scripts/gen-certs.sh)"
fi

# ---------------------------------------------------------------------------- build and start
step "Building and starting the services (the first run downloads and builds images: 5 to 15 minutes)"
if ! "${DC[@]}" up -d $BUILD; then
  "${DC[@]}" ps -a
  die "some services did not start (see the messages above). Fix the cause, then run ./install.sh again: data and secrets are kept"
fi

step "Waiting for the API to become healthy"
api_id="$("${DC[@]}" ps -q api)"
for _ in $(seq 1 120); do
  state="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$api_id" 2>/dev/null || echo unknown)"
  [ "$state" = healthy ] && break
  [ "$state" = exited ] && { "${DC[@]}" logs --tail 40 api; die "the API stopped; its last log lines are above"; }
  sleep 5
done
[ "$state" = healthy ] || { "${DC[@]}" logs --tail 40 api; die "the API is not healthy after 10 minutes; see the log lines above"; }

step "Protecting the audit log and chain of custody in the database"
"${DC[@]}" exec -T postgres sh -c 'PGOPTIONS=--client-min-messages=warning psql -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "${POSTGRES_DB:-onx}"' \
  < infrastructure/database/harden.sql >/dev/null

code="$(curl -sk -o /dev/null -w '%{http_code}' --resolve "$DOMAIN:$HTTPS_PORT:127.0.0.1" "https://$DOMAIN:$HTTPS_PORT/api/health" || true)"
[ "$code" = 200 ] || warn "the console did not answer through the TLS proxy yet (HTTP $code); check with ./install.sh --status"

# ---------------------------------------------------------------------------- summary
echo
printf '%sOBSIDIAN NEXUS is running.%s\n\n' "$G$B" "$N"
echo "  Address      $URL"
echo "  User         admin"
if [ "$FRESH" = true ]; then
  echo "  Password     $(getenv ONX_BOOTSTRAP_ADMIN_PASSWORD)   (first sign-in only: you will choose a new one)"
else
  echo "  Password     unchanged"
fi
[ "$(getenv ONX_LOAD_DEMO_DATA)" = true ] && echo "  Data         demonstration dataset loaded (every record is marked DEMO)"
echo
echo "  The certificate is self-signed: your browser shows a warning the first time."
echo "  For a real certificate, replace infrastructure/nginx/certs/onx.crt and onx.key, then ./install.sh again."
echo "  Then enable two-factor authentication under Settings."
echo
echo "  ./install.sh --status    state of the services"
echo "  ./install.sh --logs      follow the API and worker logs"
echo "  ./install.sh --stop      stop (data kept)        ./install.sh --start    start again"
echo "  ./install.sh             update after a git pull (data and secrets kept)"
echo "  ./install.sh --uninstall remove the containers and ALL data"
