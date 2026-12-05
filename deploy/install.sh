#!/usr/bin/env bash
# Installs the Aegis relay server on a Debian/Ubuntu VPS with Docker.
#
#   cd aegis
#   sudo AEGIS_SERVER_KEY='...' bash deploy/install.sh
#
# The key can also be placed in deploy/.env first (see deploy/export-key.ps1).
# The server listens on 127.0.0.1:8443 only; publish it with deploy/setup-tor.sh
# or a TLS reverse proxy (deploy/Caddyfile).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$ROOT/deploy/.env"
OWNER_KEY="9b714d3e9f6b7d248a15c7302d3b1ff391ca416c98ccc935bb4349f00eec5884"

if [ "$(id -u)" -ne 0 ]; then
    echo "run as root: sudo AEGIS_SERVER_KEY='...' bash deploy/install.sh" >&2
    exit 1
fi

if [ -z "${AEGIS_SERVER_KEY:-}" ] && [ -f "$ENV_FILE" ]; then
    # shellcheck disable=SC1090
    . "$ENV_FILE"
fi
if [ -z "${AEGIS_SERVER_KEY:-}" ]; then
    read -r -s -p "launch key (AEGIS_SERVER_KEY): " AEGIS_SERVER_KEY
    echo
fi
if [ -z "${AEGIS_SERVER_KEY:-}" ]; then
    echo "AEGIS_SERVER_KEY is required" >&2
    exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
    echo "installing Docker..."
    curl -fsSL https://get.docker.com | sh
fi

umask 077
printf 'AEGIS_SERVER_KEY=%s\nAEGIS_OWNER_ED_PK=%s\n' "$AEGIS_SERVER_KEY" "$OWNER_KEY" > "$ENV_FILE"
chmod 600 "$ENV_FILE"

cd "$ROOT"
if docker compose --env-file "$ENV_FILE" -f deploy/docker-compose.yml pull; then
    docker compose --env-file "$ENV_FILE" -f deploy/docker-compose.yml up -d
else
    echo "prebuilt image unavailable; building from source..."
    docker compose --env-file "$ENV_FILE" -f deploy/docker-compose.yml up -d --build
fi

echo
echo "Aegis server is running on 127.0.0.1:8443."
echo "State is kept in the Docker volume aegis-data and survives reboots."
echo "Next: sudo bash deploy/setup-tor.sh   (onion address, no client IPs)"
echo "  or: sudo apt install caddy && sudo cp deploy/Caddyfile /etc/caddy/Caddyfile"
