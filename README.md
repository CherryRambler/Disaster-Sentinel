# Disaster Sentinel

**Watches a Linux computer, detects failures and attacks, restores what was damaged from verified backups, and proves the fix worked.**

![Disaster Sentinel dashboard](docs/dashboard.png)

## How it works

**Detect → Score → Alert → Recover → Verify → Report**

For example, when an important file is deleted, the system:

1. notices the file is missing,
2. opens an incident with a risk score from 0 to 100,
3. restores the file from a clean backup,
4. checks that the restored file matches the original,
5. writes a recovery report.

Risky steps, such as restoring a database, wait for a person to approve them.

## Run it

You need **Docker Desktop** and **Python 3.10 or newer**. On Windows, use Ubuntu (WSL) with Docker's WSL integration turned on.

```bash
sudo apt install -y openssl python3-venv
git clone https://github.com/CherryRambler/Disaster-Sentinel.git
cd Disaster-Sentinel
bash run.sh
```

The first start takes several minutes. When it finishes:

1. Open **<https://localhost:8443>**. Your browser warns about the local certificate, so choose to continue.
2. Sign in with the password shown in the terminal.

Keep the terminal open. Press **Ctrl+C** once to stop. Your data is kept.

## Try this first

1. Sign in and click **Start the demo** on the first screen.
2. Watch the system find two deleted practice files, restore them and check them.
3. Click **See the report**, then try the other problems under **Drills**.

Drills only touch a practice folder, never your own files.

## What's inside

| Part | What it does |
| --- | --- |
| **Detection** | Finds unusual behaviour, failures and attacks using rules, statistics and machine learning |
| **Recovery** | Makes backups, restores damaged files and checks every fix |
| **Dashboard** | Shows what is happening, sends alerts, asks for approval and creates reports |

**Built with:** Python, FastAPI, PostgreSQL, Docker, scikit-learn, ONNX and JavaScript.

## Learn more

- [Full details](docs/DETAILS.md): architecture, safety rules, test results and known limits
- [Module guide](MODULES.md): which files belong to each part

---
