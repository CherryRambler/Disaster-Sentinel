#!/usr/bin/env bash
# Run the demo with no Linux machine: the agent runs in a container, in simulation mode.
# Works in Git Bash on Windows, and needs only bash and Docker or Podman.
#
#   ./scripts/demo.sh start        Register the demo node and start its agent
#   ./scripts/demo.sh noise        One stray failure: stays LOW, no action
#   ./scripts/demo.sh breach       HIGH, with a 6-hour CERT-In clock
#   ./scripts/demo.sh brute_force  HIGH, blocks the address (simulated)
#   ./scripts/demo.sh outage       HIGH, restarts the service (simulated)
#   ./scripts/demo.sh quake        Earthquake alert near the node plus a service failure
#   ./scripts/demo.sh stop         Stop the demo agent
set -euo pipefail
cd "$(dirname "$0")/.."

# Stops Git Bash rewriting /app/... arguments into Windows paths.
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL="*"

if docker compose version >/dev/null 2>&1; then
  compose=(docker compose)
elif podman compose version >/dev/null 2>&1; then
  compose=(podman compose)
else
  echo "Docker or Podman is required. Start it and try again." >&2
  exit 69
fi

# shellcheck disable=SC2016  # The variable and $1 expand inside the container, not here.
drill() {
  "${compose[@]}" exec -T demo-agent sh -c \
    'python /app/scripts/drill.py --server https://ingest:8444 --ca /certs/ca.crt --token "$SENTINEL_AGENT_TOKEN" "$1"' \
    sh "$1"
}

case "${1:-}" in
  start)
    token=$("${compose[@]}" run --rm -T migrate python -m sentinel.admin add-node demo-node \
      --lat 13.08 --lon 80.27 --region "Chennai (demo)" 2>/dev/null | tail -n 1 | tr -d '\r')
    [[ ${#token} -ge 32 ]] || { echo "Could not register the node. Is the system up? Run: docker compose up -d --build" >&2; exit 70; }
    umask 077
    grep -v '^DEMO_NODE_TOKEN=' .env > .env.tmp || true
    printf 'DEMO_NODE_TOKEN=%s\n' "$token" >> .env.tmp
    mv .env.tmp .env
    "${compose[@]}" --profile demo up -d --no-build --wait demo-agent
    echo "Demo agent started. Open https://localhost:8443, then try: ./scripts/demo.sh breach"
    ;;
  noise|breach|brute_force|outage)
    drill "$1"
    ;;
  quake)
    "${compose[@]}" run --rm -T migrate python -m sentinel.admin drill-hazard --lat 13.2 --lon 80.5
    drill outage
    ;;
  stop)
    "${compose[@]}" --profile demo stop demo-agent
    ;;
  *)
    sed -n '2,12p' "$0" | cut -c3-
    exit 64
    ;;
esac
