#!/usr/bin/env sh
# Regenerates backend/requirements.lock (exact versions and hashes) from backend/requirements.in,
# inside the same Python image the API uses, so the pins match its platform. Existing pins are kept: only new or
# changed requirements are resolved (delete requirements.lock first to upgrade everything).
set -eu
cd "$(dirname "$0")/../backend"
docker run --rm -v "$PWD:/w" -w /w python:3.12-slim sh -c '
  pip install -q pip-tools &&
  { [ -f requirements.lock ] && grep -v "^#" requirements.lock > /tmp/lock || true; } &&
  pip-compile -q --generate-hashes --allow-unsafe --strip-extras --no-header -o /tmp/lock requirements.in &&
  { echo "# Exact versions and hashes installed in the image (Python 3.12). Regenerate after editing requirements.in:";
    echo "#   scripts/lock-requirements.sh"; cat /tmp/lock; } > requirements.lock'
echo "backend/requirements.lock updated"
