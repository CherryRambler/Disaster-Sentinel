# Disaster Sentinel

Disaster Monitoring, Identification and Recovery for natural and man-made disasters, aligned with CERT-In reporting.

The system follows one process from end to end:

**Monitor → Detect → Identify → Analyse → Classify → Assess damage → Alert → Recover → Verify → Report**

An agent on each Linux machine watches CPU, memory, disk, network, processes, services, websites, databases, protected files and backups. A central server, built from Docker containers, finds problems, classifies each one as natural, man-made or infrastructure, gives it a severity (LOW, MEDIUM, HIGH or CRITICAL) and a risk score from 0 to 100, alerts people, runs the matching recovery playbook, checks that the recovery worked, and writes a recovery report and a CERT-In report draft.

This is an academic project from SRM Institute of Science and Technology. It is not affiliated with or endorsed by CERT-In, NDMA or USGS.

## Architecture

```
 This computer (agent)                         Server (Docker Compose)
 ┌─────────────────────────────┐  HTTPS   ┌─────────┐   ┌───────────┐
 │ metrics, logs, processes    │ ───────▶ │ ingest  │──▶│           │◀─ analytics   z-score + ML anomaly,
 │ files, services, websites   │          └─────────┘   │           │               correlation, risk score
 │ databases, network, storage │                         │ PostgreSQL│◀─ recovery    playbooks, approvals,
 │ backups (two locations)     │ ◀── actions, collected  │ repository│               alerts, progress
 │ restore + verify (SHA-256)  │     by the agent        │           │◀─ hazards     USGS + SACHET feeds
 │ sandbox for simulations     │                         │           │◀─ dashboard   web UI and reports
 └─────────────────────────────┘                         └───────────┘     │
                                                          mailpit (alert inbox)   classifier (AI damage model)
```

Services never call each other directly, apart from the dashboard calling the classifier. They share one PostgreSQL database, each with its own login that can reach only the tables it needs. The server never runs commands on a machine: the agent connects out, collects actions, and checks them against its own allowlist first.

## Run it

You need Docker Desktop (with WSL integration turned on for Ubuntu on Windows) and Python 3.10 or newer. Run everything from Ubuntu, in the project folder:

```bash
sudo apt install -y openssl python3-venv     # once
./run.sh
```

The first run builds the images, creates passwords and certificates, registers this computer, creates the demonstration sandbox and takes the first backup. It then prints:

* the dashboard address, https://localhost:8443, and the password,
* the alert email inbox, http://localhost:8025,
* the sandbox website, http://127.0.0.1:8090.

Press **Ctrl+C once** to stop everything. Your data is kept. Run `./run.sh` again to start.

| Command | What it does |
|---|---|
| `./run.sh` | Start everything, or set it up on the first run |
| `./run.sh status` | Show the containers |
| `./run.sh stop` | Stop containers left running |
| `./run.sh reset` | Delete all data and start fresh next time (asks first) |

Your browser warns about the certificate because it is a local one. Continue past the warning for localhost only.

## The dashboard

| Tab | What it shows |
|---|---|
| **Monitor** | Live CPU, memory, disk and network; the threat level and highest risk score; a health strip for services, websites, files, databases, network, storage, processes and backups; open incidents with category, severity, risk score, affected resources, recovery progress and approvals; a 30-minute load chart, incidents by severity, the busiest processes; nearby hazards; the activity log |
| **Incidents** | Searchable incident history, filtered by status, severity, category and text |
| **Resources & backups** | The backup catalogue for both locations with clean and checksum status; every health check; the availability history; buttons to back up now, verify backups, or accept the current files as correct |
| **Recovery** | Every recovery step with its result and verification, totals, and approve or reject for waiting steps |
| **Simulations** | Buttons for each disaster simulation, and recent runs |
| **Alerts** | Every alert with severity, delivery by email or other channels, and acknowledgement |
| **Crisis reports** | The AI damage assessment of a written report and photo |
| **Compliance** | Tamper check of the audit log, CERT-In report drafts and deadlines, clock synchronisation |

Each incident has **Acknowledge**, **View recovery report**, **Download recovery report**, **Download CERT-In draft** (for reportable types) and **Close incident**.

## Disaster simulations

Every simulation changes only the sandbox in `data/sandbox`, or processes it starts itself. Run them from the **Simulations** tab, or from a terminal with `python3 scripts/simulate.py <name>`.

| Simulation | What it does | What the system does |
|---|---|---|
| Accidental file deletion | Deletes the website home page and a config file | Data loss, man-made. Restores both from the latest clean backup and checks SHA-256 |
| File corruption | Overwrites a settings file | Data corruption, man-made. Keeps the damaged copy as evidence, restores and verifies |
| Linux service failure | Kills the sandbox web server | Service failure, infrastructure. Switches the website to the standby server, restarts the service, checks both answer |
| High CPU usage | Busy processes on every core for 90 s at the lowest priority | Resource exhaustion. Clears caches; stopping the busiest process waits for approval |
| High disk usage | Fills the sandbox past its 50 MB limit | Storage pressure. Clears the cache and checks the limit |
| Network disconnection | Cuts the agent off from the server for 90 s | Server unreachable. Resolved when the agent reconnects and delivers its stored telemetry |
| Ransomware-like changes | Scrambles and renames documents and leaves a ransom note | Ransomware, man-made, CRITICAL. Preserves evidence and quarantines the files automatically; isolating the host and restoring from a clean pre-attack backup wait for approval |
| Suspicious process | Starts a harmless process that looks like a crypto miner | Suspicious process. Preserves evidence; stopping it waits for approval |
| Database failure | Damages the sandbox SQLite database | Database failure. Restore from backup waits for approval, then the integrity check runs |
| Natural disaster alert | Records a practice severe earthquake alert near the node | Natural hazard warning. Takes a precautionary backup and verifies all backups |
| Reset the sandbox | Puts everything back | Nothing to detect |

Incidents that come from an attack stay open after recovery until a person closes them. The others close themselves once every affected resource checks healthy again.

## How recovery stays safe

* **Search before restore.** The agent searches its catalogue for the latest backup that is older than the incident, scanned clean when it was made, and still matches its recorded SHA-256. A file is restored only from a copy whose fingerprint matches the known-good one, so an infected or corrupted copy is never restored.
* **Two locations.** Every backup is written to `data/backups/primary` and copied to `data/backups/offsite`, which stands in for separate storage. If the first copy fails its checksum, the second is used. Point `offsite_dir` in `agent.json` at another disk or a mounted share for real separation.
* **Protected backups.** Old backups rotate out, but the newest clean one is always kept.
* **Evidence first.** Damaged files are moved to quarantine, never deleted. Evidence archives are read-only with a recorded SHA-256.
* **Approval for critical steps.** Restoring a database, isolating the host and stopping a process always wait for an administrator. In a CRITICAL incident, every step except evidence, backup and quarantine waits.
* **Verify every step.** Each step reports whether its effect was confirmed. A step that ran but could not be verified counts as failed, raises the risk score by 15, alerts people and asks for review.
* **Honest outcomes.** If no valid copy exists, the result and the recovery report say the file could not be recovered from backups.
* **Simulation by default for system changes.** `recovery_mode` is `dry_run`, so restarting real systemd services and changing the firewall are recorded, not done. Data recovery runs for real, but only inside the folders listed in `agent.json`.

## Severity and risk score

Each incident type has a base risk in `config/config.json`. The score then rises by 3 for each extra affected resource (up to 15), 10 if a critical resource is affected, 15 if an official hazard alert covers the node, 5 if the machine-learning model agrees, and 15 each time a recovery step fails.

| Score | Severity | Meaning |
|---|---|---|
| 0 to 24 | LOW | Minor issue, recorded only |
| 25 to 49 | MEDIUM | Partial failure, automatic recovery |
| 50 to 74 | HIGH | Major disruption, automatic recovery and email alert |
| 75 to 100 | CRITICAL | Severe failure, a person approves every risky step |

## Machine learning

* **Anomaly detection.** A Local Outlier Factor model (scikit-learn) is trained per node on its own history of CPU, memory, disk, load and process count, and retrained as new normal data arrives. It finds unusual combinations a single-metric z-score misses. Because it reads the same metrics as the z-score detector, it can raise a risk score but never starts recovery on its own. In a check on 2,000 simulated normal readings it raised no false alarms, and it flagged a CPU spike to 98 %.
* **Damage classification.** A text and image model trained on CrisisMMD rates written disaster reports and photos as little or no, mild or severe damage, with an explanation. Its measured results are below.

## Configuration

* `config/config.json`: the policy profile. Detection thresholds, log signatures, correlation windows, incident categories and their base risk, severity bands, playbooks, alert levels and retention.
* `agent.json`: what this computer protects and checks. `./run.sh` writes it the first time with `scripts/make_agent_config.py`. Add your own folders under `protected`, your services under `services` (type `systemd`), and websites under `urls`.
* `.env`: passwords and mail settings, made by `scripts/setup.sh`. To send real email, set `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_STARTTLS=1` and `ALERT_EMAIL_TO`, then restart.
* Scheduled backups run inside the agent every 15 minutes. To use cron instead, see `deploy/cron/sentinel-backup`.

## Tests

```bash
python3 -m venv .venv-dev
.venv-dev/bin/pip install -r requirements/dev.txt
TEST_DATABASE_URL=postgresql+psycopg2://USER:PASSWORD@localhost:5432/DBNAME .venv-dev/bin/python -m pytest tests -q
```

The test database is wiped on each run, so use a throwaway one. 205 tests cover detection, correlation, risk, ML, backup, restore, verification, simulations, the APIs, the dashboard, least-privilege database roles, the audit log, the recovery script and setup.

## Project layout

| Folder | Contents |
|---|---|
| `src/sentinel/agent` | The agent: telemetry, checks, backups and restore (`dataguard.py`), sandbox and simulations |
| `src/sentinel/detection` | Z-score, ML anomaly and log signature detectors |
| `src/sentinel/correlation` | Correlation rules and the risk score |
| `src/sentinel/services` | The server: ingest, analytics, recovery, hazards, dashboard, classifier |
| `src/sentinel/compliance` | Tamper-evident audit log, CERT-In drafts, recovery reports |
| `src/sentinel/ml` | The damage classification model |
| `src/sentinel/web/static` | The dashboard page, script and styles |
| `scripts` | `recovery.sh`, setup, simulations, drills and module demos |
| `deploy` | Containerfile, Kubernetes, systemd and cron examples |
| `MODULES.md` | Which team member owns which part |

## Results

All numbers come from files in `reports/`. Regenerate them with the commands further down.

### Severity classifier

CrisisMMD v2.0 damage task, official agreed-label split: 2,468 train, 529 dev, 529 test. Test macro-F1 is the headline measure because the classes are imbalanced.

| Model | Macro-F1 | Accuracy |
|---|---|---|
| Majority class (baseline) | 0.257 | 0.628 |
| Text only | 0.451 | 0.537 |
| Image only | 0.537 | 0.611 |
| **Text + image, deployed** | **0.521** (95% CI 0.472–0.566) | 0.614 |

* **Fusion did not beat image-only on the test set.** The difference is -0.016 (95% CI -0.067 to +0.034), which is within noise. It does clearly beat text-only (+0.070, CI +0.027 to +0.114). In cross-validation fusion scored higher (0.529 against 0.494), but those settings were chosen on the same folds, so that figure is optimistic.
* **Unseen disasters score much lower.** Holding out one whole event at a time gives macro-F1 from 0.26 (California wildfires) to 0.50 (Iraq-Iran earthquake). This matters more than the headline: none of the training events are in India, so expect the lower range there.
* **Mild damage is the weak class** (F1 0.35, against 0.76 for severe).
* **Some test tweets also appear in training,** with different images: 68 tweets across train and dev. Without them, fused macro-F1 is 0.494.
* **The test set was scored in three runs during development,** with fused macro-F1 of 0.577, 0.557 and 0.521 as the tuning method changed. The last, and lowest, is reported because its method was the soundest, and it was fixed before seeing its score. The spread shows how sensitive this result is.
* The damage labels come from image annotators, which limits what text alone can do.

### Correlation engine against siloed alerts

This is **simulated data written by the same author as the rules** (30 runs of 12 hours). It checks the logic and shows the trade-off, and it is not field performance.

| | Siloed baseline | Correlation engine |
|---|---|---|
| False alerts per day | 14.3 | 2.1 |
| Alert precision | 0.42 | 0.75 |
| Incidents found, all | 120 of 120 | 89 of 120 |
| Incidents found, excluding the subtle type | 90 of 90 | 88 of 90 |
| Median detection delay | 0 s | 30 s |

Fewer false alarms has a cost. Almost all the misses are the deliberately included slow login attack (5 failures over 8 minutes), which sits under every threshold. The baseline only "finds" it because it alerts on every failed login. Breaches and critical faults were never missed in this simulation.

### Detectors on real data

* **NAB EC2 CPU series** (8 series, 12 human-labelled anomaly windows): the z-score detector with the 70% floor found 3 of 12 windows, and 4 of 12 without the floor. Precision was 0.28 and 0.19. A fixed 90% threshold also found 4 of 12, with precision 0.12, though it counts every sample as an alert, so its alert count is not directly comparable. **A simple z-score misses most subtle anomalies.** Treat this detector as a cheap first filter.
* **LogHub Linux_2k.log** (2,000 real lines, unlabelled): 490 lines matched failed logins and nothing else matched. No false critical or breach alerts on this sample.

### Agent overhead

0.17% CPU and 26 MB of memory, measured over 60 seconds on a 2-core VM, sampling every 2 seconds with idle log files. The systemd unit also caps it at 10% CPU and 128 MB.

## What was and wasn't verified

**Run and passing:**

* 205 automated tests against real PostgreSQL 16, including the whole flow under the restricted database roles.
* A live run of `./run.sh` on a fresh copy: build, start, registration, sandbox, first backup, then the file deletion, file corruption, service failure and database failure simulations from the dashboard, each detected, recovered and verified. Ransomware, suspicious process and natural disaster alert were also seen detected and handled in that run.

**Not run here, so check these on your machine:**

| Item | Why |
|---|---|
| The real `postgres:16` and `axllent/mailpit` images | Docker Hub is blocked in the build environment, so stand-ins were used. `postgres:16` already ran on the team's laptop |
| Docker Desktop on Windows with WSL | No Windows machine in the build environment |
| `--enforce` for real systemd restarts and firewall changes | These would change the machine. They are tested as dry runs |
| Live USGS and SACHET polling | Blocked here. They worked on the team's laptop |
| Real email through a provider | No account. Delivery to the local inbox uses the same code |

## CERT-In alignment

Based on the Directions of 28 April 2022: reporting within 6 hours of noticing, logs kept for a rolling 180 days within Indian jurisdiction, clocks synchronised to NIC or NPL NTP (or traceable to them), and the Annexure I incident types.

The system tracks the deadline, drafts the report, keeps tamper-evident records and flags clock drift. **It never files anything.** A designated Point of Contact reviews the draft and sends it, because whether an incident is reportable is a legal decision, and the category mapping here is only a suggestion. You are responsible for hosting in India and for pointing nodes at the right NTP servers. Check [cert-in.org.in](https://www.cert-in.org.in) for current rules and forms, since this is not legal advice.

## Retrain and re-evaluate

```bash
pip install -r requirements/dev.txt
export PYTHONPATH=src

# Get CrisisMMD v2.0 and its agreed-label split from https://crisisnlp.qcri.org/crisismmd,
# or the Kaggle copy on slide 14. Under one folder you need data_image/ and
# task_damage_text_img_{train,dev,test}.tsv. Check the dataset's terms of use.
python scripts/prepare_model.py            # Only if the model file is missing
python -m sentinel.ml.train --data path/to/CrisisMMD_v2.0   # Writes models/ and reports/

python eval/correlation_eval.py            # Simulated baseline comparison
python eval/real_data_eval.py              # NAB and LogHub

# On Windows, run this section in WSL2 or use `python` in place of `python3`.
# Tests need an empty throwaway database. They wipe its contents.
TEST_DATABASE_URL=postgresql+psycopg2://postgres:PASSWORD@localhost:5432/sentinel_test \
    python -m pytest tests -q
```

**Data source of the included model:** the build environment could not reach the official dataset host. The split files came from the GitHub repository `Donny-Guo/CrisisMMD_LoRA` and the images from `leo-luoson/crisismmd_Clip`. The split sizes match the published 2,468 / 529 / 529 and the image folder matches the published 18,082 total, but these are unofficial copies. Retrain on an official copy before quoting results formally.

## Where each slide lives

| Slide | Item | Code |
|---|---|---|
| 4 | Multi-container, config versioning, CI/CD | `compose.yaml`, `deploy/`, `config/config.json`, `.github/workflows/ci.yml` |
| 4 | Telemetry, low overhead, high availability | `src/sentinel/agent/daemon.py`, `deploy/systemd/`, analytics standby lock |
| 4, 12 | Tamper-evident records | `src/sentinel/compliance/audit.py` |
| 5, 10 | Correlation engine | `src/sentinel/correlation/engine.py` |
| 10 | Z-scores and regex signatures | `src/sentinel/detection/` |
| 10, 12 | Playbooks and recovery | `src/sentinel/services/recovery.py`, `scripts/recovery.sh` |
| 7, 16 | USGS and SACHET | `src/sentinel/hazards/`, `src/sentinel/services/hazards.py` |
| 9, 11 | Multimodal severity, explanations, advice | `src/sentinel/ml/` |
| 12 | Notifications (email, Slack, SMS) | `src/sentinel/services/recovery.py` |
| 13, 14 | Repository and roles, host volumes with `:Z` | `src/sentinel/db.py`, `compose.yaml` |
| 15 | Browser dashboard | `src/sentinel/services/dashboard.py`, `src/sentinel/web/static/` |

## Kubernetes

Push the images, replace `OWNER` in `deploy/k8s/sentinel.yaml`, then:

```bash
kubectl create namespace sentinel
kubectl -n sentinel create secret generic sentinel --from-env-file=.env
kubectl -n sentinel create configmap sentinel-config --from-file=config/config.json
kubectl -n sentinel create secret tls sentinel-tls --cert=deploy/certs/server.crt --key=deploy/certs/server.key
kubectl apply -f deploy/k8s/sentinel.yaml
```

NetworkPolicies need a CNI that enforces them. The anchors volume needs a storage class with ReadWriteMany, and the images need pushing to a registry you control.

## Known limits

* One operator password, with no per-user accounts. The audit log records "operator", not a named person.
* The separate backup location is a second folder unless you point it at another disk or share.
* File integrity checks hash every protected file, which suits folders of up to a few thousand files.
* Host isolation and real service restarts are dry runs unless `recovery_mode` is `enforce` and the agent runs with the right permissions.
* The place-name list for crisis reports is short and India-focused.
* The development certificates and the plain password are for local use only.
