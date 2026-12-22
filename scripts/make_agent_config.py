#!/usr/bin/env python3
"""Write agent.json for this computer, with the demonstration sandbox switched on.

    python3 scripts/make_agent_config.py --out agent.json

All paths are absolute and live under ./data, so nothing outside the project folder
is protected, backed up or changed. Edit the file afterwards to protect real folders.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
ACTIONS = ["preserve_evidence", "backup_snapshot", "clear_cache", "restart_service", "isolate_ip",
           "restore_files", "restore_database", "quarantine_files", "switch_server", "isolate_host",
           "stop_process", "verify_backups", "accept_baseline"]


def build(server: str, data: Path, ca: Path, token: Path) -> dict:
    sandbox = data / "sandbox"
    host = urlparse(server).hostname or "localhost"
    port = urlparse(server).port or 8444
    logs = [p for p in ("/var/log/syslog", "/var/log/auth.log") if os.access(p, os.R_OK)]
    return {
        "server": server,
        "ca_file": str(ca),
        "token_file": str(token),
        "interval_s": 5,
        "send_every_s": 10,
        "checks_every_s": 10,
        # System-level actions (systemctl, firewall) stay simulated. Data actions run for real,
        # but only inside the protected folders below.
        "recovery_mode": "dry_run",
        "data_mode": "enforce",
        "recovery_script": str(ROOT / "scripts" / "recovery.sh"),
        "allowed_actions": ACTIONS,
        "allowed_services": ["nginx"],
        "allow_isolate": True,
        "allow_stop_process": True,
        "allow_simulations": True,
        "log_files": logs,
        "use_journal_if_no_files": bool(shutil.which("journalctl")),
        "spool_dir": str(data / "agent" / "spool"),
        "state_dir": str(data / "agent" / "state"),
        "protected": [
            {"path": str(sandbox / "www"), "critical": True},
            {"path": str(sandbox / "app"), "critical": True},
            {"path": str(sandbox / "docs"), "critical": False},
        ],
        "databases": [{"name": "inventory", "type": "sqlite", "path": str(sandbox / "db" / "inventory.db"),
                       "critical": True}],
        # The second folder stands in for separate storage. Point it at another disk or a
        # mounted network share to keep copies off this disk.
        "backup_dir": str(data / "backups" / "primary"),
        "offsite_dir": str(data / "backups" / "offsite"),
        "keep_backups": 7,
        "backup_every_s": 900,
        "verify_every_s": 600,
        "cache_dirs": [str(sandbox / "cache")],
        "services": [
            {"name": "sandbox-web", "type": "sandbox", "critical": True},
            {"name": "sandbox-web-standby", "type": "sandbox", "critical": False},
        ],
        "urls": [{"name": "website", "endpoints": ["http://127.0.0.1:8090/", "http://127.0.0.1:8091/"],
                  "depends_on": "sandbox-web", "root": str(sandbox / "www"), "critical": True}],
        "network": [
            {"name": "sentinel-server", "host": host, "port": port, "server": True, "critical": True},
            {"name": "internet", "host": "1.1.1.1", "port": 443, "critical": False},
        ],
        "storage": [{"name": "sandbox", "path": str(sandbox), "quota_mb": 50}],
        "sandbox": {"dir": str(sandbox), "web_port": 8090, "standby_port": 8091, "quota_mb": 50},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--server", default="https://localhost:8444")
    parser.add_argument("--data", default=str(ROOT / "data"))
    parser.add_argument("--ca", default=str(ROOT / "deploy" / "certs" / "ca.crt"))
    parser.add_argument("--token-file", default=str(ROOT / ".node-token"))
    parser.add_argument("--out", default=str(ROOT / "agent.json"))
    args = parser.parse_args()
    cfg = build(args.server, Path(args.data).resolve(), Path(args.ca).resolve(), Path(args.token_file).resolve())
    Path(args.out).write_text(json.dumps(cfg, indent=2) + "\n")
    print(f"Wrote {args.out}. Sandbox: {cfg['sandbox']['dir']}")


if __name__ == "__main__":
    main()
