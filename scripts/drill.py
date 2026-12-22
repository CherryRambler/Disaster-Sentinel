#!/usr/bin/env python3
"""Send practice incidents through the real ingest API, for demos and drills.

    python scripts/drill.py --server https://localhost:8444 --ca deploy/certs/ca.crt \\
        --token TOKEN breach

Scenarios: breach, brute_force, outage, noise. Lines are tagged DRILL so they are easy
to tell apart later, and the real pipeline and tamper-evident log still record them.
"""
from __future__ import annotations

import argparse
import json
import ssl
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone

SCENARIOS = {
    "breach": ["ids[901]: DRILL BREACH detected, unexpected change to /etc/passwd"],
    "brute_force": [f"sshd[77]: DRILL Failed password for root from 203.0.113.9 port {40000 + i} ssh2" for i in range(12)],
    "outage": ["systemd[1]: nginx.service: Failed with result 'exit-code'. DRILL"] * 3,
    "noise": ["cron[12]: DRILL nightly report job FAILED"],
}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("scenario", choices=sorted(SCENARIOS))
    ap.add_argument("--server", required=True)
    ap.add_argument("--token", required=True)
    ap.add_argument("--ca")
    args = ap.parse_args()
    now = datetime.now(timezone.utc)
    body = {
        "batch_id": str(uuid.uuid4()), "sent_at": now.isoformat(),
        "logs": [{"ts": (now + timedelta(milliseconds=i)).isoformat(), "source": "drill", "line": line}
                 for i, line in enumerate(SCENARIOS[args.scenario])],
    }
    context = ssl.create_default_context(cafile=args.ca) if args.server.startswith("https") else None
    request = urllib.request.Request(
        args.server.rstrip("/") + "/v1/telemetry", data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {args.token}"},
    )
    with urllib.request.urlopen(request, context=context, timeout=15) as response:
        print(args.scenario, "sent:", response.read().decode())


if __name__ == "__main__":
    main()
