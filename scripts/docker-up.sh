#!/usr/bin/env sh
# One-command start of the full SENTINELAI stack on macOS / Linux.
#
#   ./scripts/docker-up.sh
#
# It generates .env with a random ZAP_API_KEY on first run, builds the two
# local images, starts all four services and waits for the UI. Equivalent to
# `scripts/start-lab.ps1` on Windows.
set -eu

cd "$(dirname "$0")/.."

if ! command -v docker >/dev/null 2>&1; then
    echo "docker was not found. Install Docker Desktop or Docker Engine with Compose v2." >&2
    exit 1
fi
if ! docker info >/dev/null 2>&1; then
    echo "The Docker engine is not running. Start Docker Desktop (or the docker service) and retry." >&2
    exit 1
fi
if [ ! -f .env.example ]; then
    echo ".env.example is missing; run this script from a full checkout." >&2
    exit 1
fi

generate_key() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 32
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c 'import secrets; print(secrets.token_hex(32))'
    else
        od -An -tx1 -N32 /dev/urandom | tr -d ' \n'
    fi
}

if [ ! -f .env ]; then
    key="$(generate_key)"
    sed "s|^ZAP_API_KEY=.*|ZAP_API_KEY=${key}|" .env.example > .env
    chmod 600 .env 2>/dev/null || true
    echo "Created .env with a generated ZAP_API_KEY (git-ignored)."
elif grep -qE '^ZAP_API_KEY=[[:space:]]*(replace-with-a-random-hex-string)?[[:space:]]*$' .env; then
    key="$(generate_key)"
    tmp="$(mktemp)"
    sed "s|^ZAP_API_KEY=.*|ZAP_API_KEY=${key}|" .env > "$tmp"
    mv "$tmp" .env
    echo "Replaced the placeholder ZAP_API_KEY in .env."
fi

mkdir -p data reports

# The backend image runs as uid/gid 10001. Docker Desktop maps ownership
# transparently; a native Linux engine needs the bind mounts to be writable.
if [ "$(uname -s)" = "Linux" ] && [ "$(id -u)" != "0" ]; then
    chown -R 10001:10001 data reports 2>/dev/null || \
        echo "Note: if scans cannot write their database, run: sudo chown -R 10001:10001 data reports"
fi

echo "Building and starting containers (first run downloads about 1.4 GB of images) ..."
docker compose up -d --build

if command -v curl >/dev/null 2>&1; then
    echo "Waiting for the UI on http://127.0.0.1:8080 ..."
    i=0
    while [ "$i" -lt 60 ]; do
        if curl -fsS http://127.0.0.1:8080/healthz >/dev/null 2>&1; then
            break
        fi
        i=$((i + 1))
        sleep 5
    done
fi

docker compose ps
echo
echo "UI          http://127.0.0.1:8080"
echo "API docs    http://127.0.0.1:8000/docs"
echo "Juice Shop  http://127.0.0.1:3000"
echo "Stop with:  docker compose down"
