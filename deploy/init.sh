#!/usr/bin/env bash
# Builds the image, creates one key per node inside its volume and writes the
# public keys to .env. Start over with: docker compose down -v && rm .env
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -e .env ]; then
    echo ".env existiert bereits" >&2
    exit 1
fi
docker compose build wien
env=""
for node in wien linz graz; do
    pubkey=$(docker compose run --rm --no-deps -T "$node" openledger keygen --out /data/node.key)
    env+="$(printf '%s' "$node" | tr '[:lower:]' '[:upper:]')_PUBKEY=$pubkey"$'\n'
done
printf '%s' "$env" > .env
echo "Schlüssel erzeugt. Start: docker compose up -d --wait"
