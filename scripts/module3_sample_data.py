#!/usr/bin/env python3
"""Fill an empty database with clearly labelled sample data, so the dashboard can run alone.

Run this through scripts/run_module3.sh. With --live it keeps sending sample readings,
which keeps the sample computer showing as online. Nothing here touches a real system.
"""
from __future__ import annotations

import argparse
import hashlib
import random
import secrets
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import sqlalchemy as sa

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinel.compliance import audit  # noqa: E402
from sentinel.config import load_policy  # noqa: E402
from sentinel.db import get_engine, hazard_events, incidents, metrics, nodes, recovery_actions  # noqa: E402
from sentinel.services.recovery import RecoveryEngine  # noqa: E402

NODE = "sample-node"
INCIDENTS = [
    dict(category="cyber_breach", severity="HIGH", title="Sample: possible security breach",
         summary="Sample data. The logs reported a security breach, so evidence was preserved and the response team was told.",
         reasons=["The logs report a security breach"], attrs={"signature": "breach_keyword"}),
    dict(category="brute_force", severity="HIGH", title="Sample: repeated failed logins from 203.0.113.9",
         summary="Sample data. 12 failed logins came from 203.0.113.9 in the last 10 minutes.",
         reasons=["12 failed logins from one address, limit is 8"], attrs={"ip": "203.0.113.9", "count": 12}),
    dict(category="isolated_signal", severity="LOW", title="Sample: brief unusual activity",
         summary="Sample data. One logged service failure. Nothing else supports a problem, so no action was taken.",
         reasons=["Single signal: a logged service failure"], attrs={}),
]


def seed(engine: sa.Engine) -> None:
    policy = load_policy(ROOT / "config" / "config.json")
    now = datetime.now(timezone.utc)
    with engine.begin() as conn:
        audit.append(conn, "policy_loaded", {"version": policy.profile_version}, now)
        conn.execute(nodes.insert().values(
            id=NODE, token_hash=hashlib.sha256(secrets.token_bytes(32)).hexdigest(), hostname="sample-node",
            region="Chennai (sample)", lat=13.08, lon=80.27,
        ))
        conn.execute(hazard_events.insert().values(
            source="drill", external_id="sample-earthquake", hazard_type="earthquake", severity="moderate",
            title="Sample earthquake alert", lat=13.2, lon=80.5, radius_km=150.0, verified=True,
            starts_at=now - timedelta(minutes=5), expires_at=now + timedelta(hours=12), raw={"sample": True},
        ))
        for item in INCIDENTS:
            playbook = policy.playbooks.get(item["category"])
            certin = playbook.certin_type if playbook else None
            incident_id = conn.execute(incidents.insert().values(
                node_id=NODE, status="open", noticed_at=now, last_signal_at=now, certin_type=certin,
                certin_deadline=now + timedelta(hours=policy.compliance.report_deadline_hours) if certin else None,
                **item,
            ).returning(incidents.c.id)).scalar_one()
            audit.append(conn, "incident_opened", {
                "incident": incident_id, "node": NODE, "category": item["category"],
                "severity": item["severity"], "reasons": item["reasons"], "certin_type": certin,
            }, now)

    # The real recovery engine queues the actions from the real playbooks.
    RecoveryEngine(engine, policy).tick(now)

    with engine.begin() as conn:
        for action in conn.execute(sa.select(recovery_actions)).mappings().all():
            if action["action"] == "isolate_ip":
                # Left waiting so the approve and reject buttons can be tried.
                conn.execute(recovery_actions.update().where(recovery_actions.c.id == action["id"]).values(
                    status="awaiting_approval", expires_at=now + timedelta(hours=12),
                ))
                continue
            output = f"DRY RUN, sample result for {action['action']}"
            conn.execute(recovery_actions.update().where(recovery_actions.c.id == action["id"]).values(
                status="done", claimed_at=now, finished_at=now, exit_code=0, dry_run=True, output=output,
            ))
            audit.append(conn, "recovery_finished", {
                "action_id": action["id"], "incident": action["incident_id"], "node": NODE,
                "action": action["action"], "arg": action["arg"], "status": "done", "exit_code": 0,
                "dry_run": True, "output_sha256": hashlib.sha256(output.encode()).hexdigest(),
            }, now)


def send_reading(engine: sa.Engine, rng: random.Random) -> None:
    now = datetime.now(timezone.utc)
    with engine.begin() as conn:
        conn.execute(metrics.insert().inline().values(
            ts=now, node_id=NODE, cpu=max(rng.gauss(32, 6), 0), mem=max(rng.gauss(54, 2), 0), disk=61.0, load1=0.4,
            processed=True,
        ))
        conn.execute(nodes.update().where(nodes.c.id == NODE).values(
            last_seen=now, clock_skew_s=0.1,
            agent={"version": "sample", "mode": "dry_run",
                   "recovery_ready": True, "ntp_synced": True, "sources": ["sample log"], "spooled": 0},
        ))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--live", action="store_true", help="Keep sending sample readings after seeding")
    args = parser.parse_args()
    engine = get_engine()
    rng = random.Random()
    if args.live:
        while True:
            send_reading(engine, rng)
            time.sleep(5)
    seed(engine)
    send_reading(engine, rng)
    print("Sample data loaded.")


if __name__ == "__main__":
    main()
