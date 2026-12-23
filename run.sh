#!/usr/bin/env bash
# Disaster Sentinel: one command to set up, start and stop the whole project.
#
#   ./run.sh          Start everything. The first run builds and registers this computer.
#                     Press Ctrl+C once to stop everything. Your data is kept.
#   ./run.sh status   Show the containers.
#   ./run.sh stop     Stop the containers if something was left running.
#   ./run.sh reset    Delete all data and start from scratch next time (asks first).
#
# Settings you can change: SENTINEL_NODE (default my-laptop), SENTINEL_LAT, SENTINEL_LON,
# SENTINEL_REGION (default Chennai).
set -euo pipefail
cd "$(dirname "$0")"

NODE=${SENTINEL_NODE:-my-laptop}
LAT=${SENTINEL_LAT:-13.08}
LON=${SENTINEL_LON:-80.27}
REGION=${SENTINEL_REGION:-Chennai}

say() { printf '\n== %s\n' "$*"; }
fail() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

check_docker() {
  command -v docker >/dev/null || fail "Docker isn't installed here. Install Docker Desktop and turn on WSL integration for Ubuntu."
  docker version >/dev/null 2>&1 || fail "Docker isn't reachable. Start Docker Desktop, wait for 'Engine running', and try again."
  docker compose version >/dev/null 2>&1 || fail "Docker Compose isn't available. Update Docker Desktop."
}

wait_for_dashboard() {
  local tries=0
  until python3 -c "import ssl,urllib.request;urllib.request.urlopen('https://localhost:8443/healthz',context=ssl._create_unverified_context(),timeout=3)" 2>/dev/null; do
    tries=$((tries + 1))
    if [[ $tries -gt 90 ]]; then
      docker compose ps -a
      fail "The dashboard did not start. Run: docker compose logs migrate dashboard"
    fi
    sleep 2
  done
}

node_registered() {
  [[ -s .node-token ]] || return 1
  local count
  local password
  password=$(grep '^DB_OWNER_PASSWORD=' .env | cut -d= -f2)
  count=$(docker compose exec -T -e PGPASSWORD="$password" db psql -h 127.0.0.1 -U sentinel_owner -d sentinel -tAc \
    "SELECT count(*) FROM nodes WHERE id = '$NODE'" 2>/dev/null || echo 0)
  [[ "$count" == "1" ]]
}

start() {
  check_docker
  command -v python3 >/dev/null || fail "python3 is missing. Run: sudo apt install -y python3 python3-venv"
  chmod +x scripts/*.sh
  ./scripts/setup.sh >/dev/null

  say "Building the images (the first time takes several minutes)"
  docker compose build
  say "Starting the server"
  docker compose up -d
  wait_for_dashboard

  if ! node_registered; then
    say "Registering this computer as $NODE"
    docker compose run --rm -T migrate python -m sentinel.admin add-node "$NODE" \
      --lat "$LAT" --lon "$LON" --region "$REGION" 2>/dev/null | tail -1 > .node-token
    [[ -s .node-token ]] || fail "Could not register this computer. Run: docker compose logs migrate"
  fi

  if [[ ! -x .venv/bin/python ]]; then
    say "Creating the agent's Python environment"
    python3 -m venv .venv || fail "Could not create .venv. Run: sudo apt install -y python3-venv"
  fi
  if ! cmp -s requirements/agent.txt .venv/.agent-requirements 2>/dev/null; then
    .venv/bin/pip install -q -r requirements/agent.txt
    cp requirements/agent.txt .venv/.agent-requirements
  fi
  if [[ -f agent.json ]] && ! grep -q '"sandbox"' agent.json; then
    mv agent.json agent.json.old
    echo "Saved your old agent settings as agent.json.old and wrote new ones."
  fi
  [[ -f agent.json ]] || .venv/bin/python scripts/make_agent_config.py --out agent.json >/dev/null

  cat <<INFO

  READY. Three steps to see it work:

  1. Open       https://localhost:8443
                (your browser warns about the local certificate, so choose to continue)
  2. Sign in    $(grep '^OPERATOR_PASSWORD=' .env | cut -d= -f2)
  3. Click      Start the demo

  Keep this terminal open. Press Ctrl+C once to stop. Your data is kept.
  Alert emails: http://localhost:8025   Practice website: http://127.0.0.1:8090

INFO
  trap ':' INT
  PYTHONPATH=src .venv/bin/python -m sentinel.agent.daemon --config agent.json || true
  trap - INT
  say "Stopping the server. Your data is kept."
  docker compose down
}

case "${1:-start}" in
  start) start ;;
  status) check_docker; docker compose ps -a ;;
  stop) check_docker; docker compose down ;;
  reset)
    check_docker
    read -r -p "This deletes every incident, backup record, sandbox file and setting except .env. Type yes: " answer
    [[ "$answer" == "yes" ]] || { echo "Nothing deleted."; exit 0; }
    docker compose down -v
    # The database folder belongs to the container's postgres user, so a container removes it.
    docker run --rm -v "$PWD/data:/data" docker.io/library/postgres:16 rm -rf /data/postgres
    rm -rf data/agent data/backups data/sandbox .node-token agent.json
    echo "Deleted. Run ./run.sh to start fresh."
    ;;
  *) sed -n '2,11p' "$0" | cut -c3-; exit 64 ;;
esac