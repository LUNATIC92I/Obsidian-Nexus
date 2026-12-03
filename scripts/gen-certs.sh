#!/usr/bin/env sh
# Self-signed certificate for local or lab use. Use a certificate from your CA in production.
set -eu
dir="$(dirname "$0")/../infrastructure/nginx/certs"
mkdir -p "$dir"
cn="${1:-localhost}"
openssl req -x509 -newkey rsa:3072 -sha256 -days 365 -nodes \
  -keyout "$dir/onx.key" -out "$dir/onx.crt" -subj "/CN=$cn" \
  -addext "subjectAltName=DNS:$cn,DNS:localhost,IP:127.0.0.1"
chmod 600 "$dir/onx.key"
echo "certificate written to $dir"
