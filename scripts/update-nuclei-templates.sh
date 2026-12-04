#!/usr/bin/env sh
# Install or update the nuclei template set in the Docker volume that sandboxed nuclei runs mount read-only.
# Run it on the host whose Docker daemon executes the tools, from a network that can reach GitHub:
#   scripts/update-nuclei-templates.sh            # nuclei's own updater (GitHub API)
#   scripts/update-nuclei-templates.sh --git      # shallow clone of the templates repository instead
# Scans never download templates themselves: they run on the scan network without Internet access.
set -eu
volume=onx-nuclei-templates  # same name as NUCLEI_TEMPLATES_VOLUME in backend/onx/tools/registry.py
image="${ONX_NUCLEI_IMAGE:-projectdiscovery/nuclei:latest}"
docker volume create "$volume" >/dev/null

if [ "${1:-}" = "--git" ]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  git clone --quiet --depth 1 https://github.com/projectdiscovery/nuclei-templates.git "$tmp/t"
  rm -rf "$tmp/t/.git"
  docker run --rm -v "$tmp/t:/src:ro" -v "$volume:/dst" alpine:3 \
    sh -c 'find /dst -mindepth 1 -delete && cp -a /src/. /dst/'
else
  docker run --rm -v "$volume:/root/nuclei-templates" "$image" \
    -update-templates -ud /root/nuclei-templates -no-color
fi

count="$(docker run --rm -v "$volume:/t:ro" alpine:3 sh -c 'find /t -name "*.yaml" | wc -l')"
echo "nuclei templates in volume $volume: $count"
