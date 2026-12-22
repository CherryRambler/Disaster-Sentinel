#!/usr/bin/env bash
# Module 2 demo: run the real recovery script. Needs no root, database or Docker.
#
# Backup, evidence and cache clearing really run, but only inside a temporary folder that
# is deleted at the end. Restarting a service and blocking an address are dry runs, so
# nothing on this computer changes.
set -euo pipefail
cd "$(dirname "$0")/.."

box=$(mktemp -d)
trap 'rm -rf -- "$box"' EXIT
mkdir -p "$box/app" "$box/cache"
echo "Sample application file" > "$box/app/settings.conf"
echo "Sample cached data" > "$box/cache/old.tmp"
echo "Sample log line" > "$box/app.log"

export SENTINEL_RECOVERY_TEST_ROOT="$box"
export SENTINEL_TEST_BACKUP_PATHS="$box/app"
export SENTINEL_TEST_CACHE_DIRS="$box/cache"
export SENTINEL_TEST_LOG_PATHS="$box/app.log"
recovery=scripts/recovery.sh

heading() { printf '\n%s\n' "$1"; }
refused() {
  local code=0
  "$recovery" --dry-run "$@" 2>&1 || code=$?
  if [[ $code -eq 0 ]]; then
    echo "Expected this to be refused, but it was allowed." >&2
    exit 1
  fi
  echo "Refused, exit code $code"
}

heading "Check the script is ready"
"$recovery" status

heading "Back up the sample application folder (real, in the temporary folder)"
"$recovery" --enforce backup_snapshot
(cd "$box/backups" && sha256sum -c ./*.sha256)
tar -tzf "$box"/backups/backup-*.tar.gz | sed 's/^/  In the backup: /'

heading "Preserve evidence from the sample log (real, in the temporary folder)"
"$recovery" --enforce preserve_evidence
(cd "$box/evidence" && sha256sum -c ./*.sha256)

heading "Clear the sample cache folder (real, in the temporary folder)"
"$recovery" --enforce clear_cache
echo "Files left in the cache folder: $(find "$box/cache" -type f | wc -l)"

heading "Restart a service (dry run)"
"$recovery" --dry-run restart_service nginx

heading "Block an attacker's address (dry run, using a reserved example address)"
"$recovery" --dry-run isolate_ip 203.0.113.9

heading "Safety checks"
echo "Restarting SSH, which could lock you out:"
refused restart_service ssh
echo "A malformed address:"
refused isolate_ip 'not-an-address;reboot'
echo "An action that isn't on the list:"
refused delete_everything

heading "Demo finished. The temporary folder has been deleted."
echo "File and database restore run from the agent and the dashboard. See README.md, Simulations."
