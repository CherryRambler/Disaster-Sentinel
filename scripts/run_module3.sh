#!/usr/bin/env bash
# Module 3: run the dashboard by itself, with a throwaway database and labelled sample data.
#
#   ./scripts/run_module3.sh start   Fresh database and sample data, then the dashboard
#   ./scripts/run_module3.sh stop    Delete the throwaway database
#
# Needs Docker for the database. Press Ctrl+C to stop the dashboard.
set -euo pipefail
cd "$(dirname "$0")/.."

CONTAINER=sentinel-module3-db
DB_PORT=${MODULE3_DB_PORT:-55432}
WEB_PORT=${MODULE3_WEB_PORT:-8443}

remove_db() { docker rm -f -v "$CONTAINER" >/dev/null 2>&1 || true; }

start() {
  [[ -x .venv/bin/python ]] || { echo "Create .venv first, using the steps in MODULES.md." >&2; exit 69; }
  docker version >/dev/null 2>&1 || { echo "Docker isn't reachable. Start Docker Desktop, turn on WSL integration for Ubuntu, and try again." >&2; exit 69; }
  ./scripts/setup.sh >/dev/null

  set -a
  # shellcheck disable=SC1091  # setup.sh has just written this file.
  source ./.env
  set +a
  export PYTHONPATH=src SENTINEL_CONFIG=config/config.json CLASSIFIER_URL=http://127.0.0.1:8002

  echo "Starting a fresh throwaway database"
  remove_db
  docker run -d --name "$CONTAINER" -p "127.0.0.1:$DB_PORT:5432" \
    -e POSTGRES_USER=sentinel_owner -e POSTGRES_DB=sentinel -e POSTGRES_PASSWORD="$DB_OWNER_PASSWORD" \
    docker.io/library/postgres:16 >/dev/null

  local tries=0
  until docker exec "$CONTAINER" pg_isready -q -h 127.0.0.1 -U sentinel_owner -d sentinel 2>/dev/null; do
    tries=$((tries + 1))
    if [[ $tries -ge 60 || "$(docker inspect -f '{{.State.Running}}' "$CONTAINER")" != "true" ]]; then
      docker logs --tail 20 "$CONTAINER" >&2
      echo "The database didn't start. The lines above say why." >&2
      exit 70
    fi
    sleep 1
  done

  local owner="postgresql+psycopg2://sentinel_owner:$DB_OWNER_PASSWORD@127.0.0.1:$DB_PORT/sentinel"
  DATABASE_URL=$owner .venv/bin/python -m sentinel.admin migrate
  DATABASE_URL=$owner .venv/bin/python scripts/module3_sample_data.py

  DATABASE_URL=$owner .venv/bin/python scripts/module3_sample_data.py --live &
  readings=$!
  trap 'kill "$readings" 2>/dev/null || true' EXIT

  echo
  echo "Dashboard: https://localhost:$WEB_PORT"
  echo "Password:  $OPERATOR_PASSWORD"
  echo "Your browser will warn about the local certificate. That's expected here, so continue past it."
  echo "Press Ctrl+C to stop."
  echo
  DATABASE_URL="postgresql+psycopg2://sentinel_dashboard:$SENTINEL_DASHBOARD_PASSWORD@127.0.0.1:$DB_PORT/sentinel" \
    .venv/bin/python -m uvicorn sentinel.services.dashboard:app --host 127.0.0.1 --port "$WEB_PORT" \
    --ssl-keyfile deploy/certs/server.key --ssl-certfile deploy/certs/server.crt --log-level warning
}

case "${1:-}" in
  start) start ;;
  stop) remove_db; echo "Throwaway database deleted." ;;
  *) sed -n '2,7p' "$0" | cut -c3-; exit 64 ;;
esac
