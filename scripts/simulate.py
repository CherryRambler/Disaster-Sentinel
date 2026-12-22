#!/usr/bin/env python3
"""Run a disaster simulation from the terminal, on this computer's sandbox only.

    python3 scripts/simulate.py --list
    python3 scripts/simulate.py file_deletion

The running agent notices the damage at its next check, usually within 10 seconds.
The dashboard's Simulations tab does the same thing with a button.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinel.agent.sandbox import SCENARIOS, Sandbox  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("scenario", nargs="?", choices=[s for s in SCENARIOS if s != "natural_disaster"])
    parser.add_argument("--config", default=str(ROOT / "agent.json"))
    parser.add_argument("--list", action="store_true", help="List the simulations")
    args = parser.parse_args()
    if args.list or not args.scenario:
        for key, (title, text) in SCENARIOS.items():
            where = "dashboard only" if key == "natural_disaster" else key
            print(f"{where:24} {title}: {text}")
        return 0
    cfg = json.loads(Path(args.config).read_text())
    if not cfg.get("sandbox") or not cfg.get("allow_simulations"):
        print("This agent.json has no sandbox or does not allow simulations.", file=sys.stderr)
        return 2
    sandbox = Sandbox(cfg, Path(cfg["state_dir"]))
    print(sandbox.simulate(args.scenario))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
