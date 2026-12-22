#!/usr/bin/env bash
# recovery.sh: the actions the agent may run on a node (slide 10, technique 4).
#
#   recovery.sh [--dry-run|--enforce] <action> [target]
#
# Actions: preserve_evidence, backup_snapshot, clear_cache, restart_service <unit>,
#          isolate_ip <address>, isolate_host <server address>, status
#
# Dry run is the default. Pass --enforce to really change the system.
# Install this file as root-owned and not writable by the agent user. Everything it
# receives is validated here too, since this is the privilege boundary.

set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

CONF=${SENTINEL_RECOVERY_CONF:-/etc/sentinel/recovery.conf}
EVIDENCE_DIR=/var/lib/sentinel/evidence
BACKUP_DIR=/var/lib/sentinel/backups
BACKUP_PATHS=""
CACHE_DIRS=""
LOG_PATHS="/var/log/syslog /var/log/auth.log"
NFT_TABLE=sentinel
# Only load the config when root owns it, so a less privileged user cannot change these paths.
if [[ -f "$CONF" && "$(stat -c %u "$CONF")" == "0" ]]; then
  # shellcheck disable=SC1090
  source "$CONF"
fi
# Tests may redirect paths to a temporary directory. Never set this in production.
if [[ -n "${SENTINEL_RECOVERY_TEST_ROOT:-}" ]]; then
  EVIDENCE_DIR="$SENTINEL_RECOVERY_TEST_ROOT/evidence"
  BACKUP_DIR="$SENTINEL_RECOVERY_TEST_ROOT/backups"
  BACKUP_PATHS="${SENTINEL_TEST_BACKUP_PATHS:-}"
  CACHE_DIRS="${SENTINEL_TEST_CACHE_DIRS:-}"
  LOG_PATHS="${SENTINEL_TEST_LOG_PATHS:-}"
fi

DRY_RUN=${SENTINEL_DRY_RUN:-1}
case "${1:-}" in
  --dry-run) DRY_RUN=1; shift ;;
  --enforce) DRY_RUN=0; shift ;;
esac
ACTION=${1:-}
TARGET=${2:-}
[[ $# -le 2 ]] || { echo "Too many arguments" >&2; exit 64; }

say() { logger -t sentinel-recovery -- "$*" 2>/dev/null || true; echo "$*"; }
# A dry run changes nothing, so it must not report that something happened.
say_done() { [[ "$DRY_RUN" != "0" ]] || say "$@"; }
run() {
  if [[ "$DRY_RUN" != "0" ]]; then
    printf 'DRY RUN, would run:'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}
stamp() { date -u +%Y%m%dT%H%M%SZ; }
require_no_target() {
  [[ -z "$TARGET" ]] || { echo "$ACTION takes no target" >&2; exit 64; }
}

preserve_evidence() {
  require_no_target
  local out existing=() path
  out="$EVIDENCE_DIR/evidence-$(stamp).tar.gz"
  for path in $LOG_PATHS; do
    [[ -e "$path" ]] && existing+=("$path")
  done
  run mkdir -p "$EVIDENCE_DIR"
  if [[ ${#existing[@]} -eq 0 ]]; then
    echo "No log files found to preserve"
    exit 0
  fi
  run tar --warning=no-file-changed -czf "$out" "${existing[@]}"
  if [[ "$DRY_RUN" == "0" ]]; then
    sha256sum "$out" > "$out.sha256"
    chmod 400 "$out" "$out.sha256"
    say "Evidence preserved at $out, sha256 $(cut -d' ' -f1 "$out.sha256")"
  fi
}

backup_snapshot() {
  require_no_target
  if [[ -z "$BACKUP_PATHS" ]]; then
    echo "BACKUP_PATHS is empty in $CONF. Nothing to back up." >&2
    exit 78
  fi
  local out paths=() path
  out="$BACKUP_DIR/backup-$(stamp).tar.gz"
  for path in $BACKUP_PATHS; do
    [[ -e "$path" ]] && paths+=("$path")
  done
  [[ ${#paths[@]} -gt 0 ]] || { echo "None of BACKUP_PATHS exist" >&2; exit 66; }
  run mkdir -p "$BACKUP_DIR"
  run tar --warning=no-file-changed -czf "$out" "${paths[@]}"
  if [[ "$DRY_RUN" == "0" ]]; then
    sha256sum "$out" > "$out.sha256"
    say "Backup written to $out"
    # Keep the seven newest backups.
    find "$BACKUP_DIR" -maxdepth 1 -name 'backup-*.tar.gz' -printf '%T@ %p\n' | sort -rn \
      | tail -n +8 | cut -d' ' -f2- | while read -r old; do rm -f -- "$old" "$old.sha256"; done
  fi
}

clear_cache() {
  require_no_target
  local dir
  if [[ -z "$CACHE_DIRS" ]]; then
    echo "CACHE_DIRS is empty in $CONF. Nothing to clear." >&2
    exit 78
  fi
  # Clears only directories an administrator listed. Never system paths.
  for dir in $CACHE_DIRS; do
    case "$dir" in
      /|/bin*|/boot*|/dev*|/etc*|/home|/lib*|/proc*|/root|/sbin*|/sys*|/usr|/usr/bin*|/usr/lib*|/var|/var/log*|/var/lib)
        echo "Refusing to clear protected path $dir" >&2; exit 65 ;;
    esac
    if [[ -d "$dir" && ! -L "$dir" ]]; then
      run find "$dir" -xdev -mindepth 1 -delete
      say_done "Cleared cache directory $dir"
    fi
  done
}

restart_service() {
  [[ "$TARGET" =~ ^[A-Za-z0-9@._-]{1,120}$ && "$TARGET" != -* ]] || { echo "Invalid service name" >&2; exit 65; }
  case "$TARGET" in
    ssh|ssh.service|sshd|sshd.service|systemd-*|dbus*|sentinel-agent*)
      echo "Refusing to restart $TARGET automatically. It could cut off access." >&2; exit 77 ;;
  esac
  run systemctl restart -- "$TARGET"
  say_done "Restarted $TARGET"
}

valid_ip() {
  local ip=$1
  [[ "$ip" =~ ^[0-9a-fA-F:.]{2,45}$ ]] || return 1
  python3 -I -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "$ip" 2>/dev/null
}

isolate_ip() {
  valid_ip "$TARGET" || { echo "Invalid IP address" >&2; exit 65; }
  local family=ip
  [[ "$TARGET" == *:* ]] && family=ip6
  run nft add table inet "$NFT_TABLE"
  run nft "add chain inet $NFT_TABLE input { type filter hook input priority -10 ; }"
  run nft add rule inet "$NFT_TABLE" input "$family" saddr "$TARGET" counter drop
  say_done "Blocked inbound traffic from $TARGET. Undo with: nft delete table inet $NFT_TABLE"
}

# Cut the machine off from every network except the Sentinel server, so a compromised
# host cannot spread an attack but can still be monitored and told to recover.
isolate_host() {
  valid_ip "$TARGET" || { echo "Invalid server address" >&2; exit 65; }
  local family=ip
  [[ "$TARGET" == *:* ]] && family=ip6
  run nft add table inet "$NFT_TABLE"
  run nft "add chain inet $NFT_TABLE isolate_in { type filter hook input priority -10 ; policy drop ; }"
  run nft "add chain inet $NFT_TABLE isolate_out { type filter hook output priority -10 ; policy drop ; }"
  run nft add rule inet "$NFT_TABLE" isolate_in iif lo accept
  run nft add rule inet "$NFT_TABLE" isolate_out oif lo accept
  run nft add rule inet "$NFT_TABLE" isolate_in ct state established,related accept
  run nft add rule inet "$NFT_TABLE" isolate_out ct state established,related accept
  run nft add rule inet "$NFT_TABLE" isolate_in "$family" saddr "$TARGET" accept
  run nft add rule inet "$NFT_TABLE" isolate_out "$family" daddr "$TARGET" accept
  say_done "Isolated this host. Only $TARGET can be reached. Undo with: nft delete table inet $NFT_TABLE"
}

case "$ACTION" in
  isolate_host)      isolate_host ;;
  preserve_evidence) preserve_evidence ;;
  backup_snapshot)   backup_snapshot ;;
  clear_cache)       clear_cache ;;
  restart_service)   restart_service ;;
  isolate_ip)        isolate_ip ;;
  status)            echo "Recovery script ready, dry run: $DRY_RUN" ;;
  *) echo "Unknown action: ${ACTION:-none}" >&2; exit 64 ;;
esac
