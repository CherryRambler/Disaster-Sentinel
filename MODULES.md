# The three modules

The project is split into three modules, one per team member. All three run together with `./run.sh`.

| Module | Brief steps | Main files |
|---|---|---|
| 1. Monitoring and AI Detection | Monitor, Detect, Identify, Analyse, Classify | `src/sentinel/agent/daemon.py`, `agent/checks.py`, `detection/`, `correlation/engine.py`, `correlation/risk.py`, `services/ingest.py`, `services/analytics.py`, `services/hazards.py`, `ml/`, `services/classifier.py` |
| 2. Backup and Recovery | Assess damage, Recover, Verify | `src/sentinel/agent/dataguard.py`, `agent/sandbox.py`, `agent/sandbox_web.py`, `services/recovery.py`, `scripts/recovery.sh`, `config/config.json` (playbooks) |
| 3. Dashboard, Alerts and Reports | Alert, Report, simulations | `src/sentinel/services/dashboard.py`, `web/static/`, `compliance/report.py`, `compliance/audit.py`, `scripts/simulate.py`, `run.sh`, `compose.yaml`, `deploy/` |

## What to show for each module

**Module 1.** On the Monitor tab: the live CPU, memory, disk and network tiles, the health strip, the load chart and busiest processes. Each incident's category (natural, man-made or infrastructure), severity and risk score, with "How the risk score was worked out". Terminal demo without Docker: `.venv/bin/python scripts/module1_demo.py`.

**Module 2.** Run the file deletion, ransomware or database failure simulation, then show the recovery steps, the SHA-256 verification under each step, and the approval buttons. On Resources & backups: the backup catalogue in two locations, clean status and checksums. Files on disk: `data/backups/primary`, `data/backups/offsite`, `data/agent/state/quarantine` and `data/agent/state/evidence`. Terminal demo without Docker: `./scripts/module2_demo.sh`.

**Module 3.** The tabs themselves, the Alerts tab and the email inbox at http://localhost:8025, Acknowledge, the recovery report (view and download), the CERT-In draft, the incident history search, and the tamper check on the Compliance tab.
