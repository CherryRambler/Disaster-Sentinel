"""Demonstration sandbox and disaster simulations (brief section 3, "Disaster simulation").

Every simulation works only inside one sandbox folder that this module creates, plus
processes it starts itself. Nothing outside the sandbox is touched, so the system can
be demonstrated on a real laptop without damaging it.

The sandbox holds a small website served by two local web servers (a main one and a
standby), application settings, office documents, a SQLite database and a cache folder.
"""
from __future__ import annotations

import json
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import psutil

SCENARIOS = {
    "file_deletion": ("Accidental file deletion", "Deletes the website's home page and an application config file."),
    "file_corruption": ("File corruption", "Overwrites the application settings file with damaged content."),
    "service_failure": ("Linux service failure", "Crashes the sandbox web server process."),
    "high_cpu": ("High CPU usage", "Runs busy processes on every CPU core for 90 seconds at the lowest priority."),
    "high_disk": ("High disk usage", "Fills the sandbox cache past its storage limit."),
    "network_disconnection": ("Network disconnection", "Cuts this node off from the server for 90 seconds."),
    "ransomware": ("Ransomware-like file changes", "Scrambles and renames sandbox documents and leaves a ransom note."),
    "suspicious_process": ("Suspicious process", "Starts a harmless process that looks like a cryptocurrency miner."),
    "database_failure": ("Database failure", "Damages the header of the sandbox inventory database."),
    "natural_disaster": ("Natural disaster alert", "Records a practice severe earthquake alert at this node's location."),
    "reset": ("Reset the sandbox", "Puts every sandbox file, service and database back to its original state."),
}
CPU_MARKER = "sentinel-sim-cpu"
MINER_MARKER = "sentinel-sim-miner"

SITE = {
    "index.html": """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Relief Coordination Portal</title>
<link rel="stylesheet" href="style.css"></head>
<body><h1>Relief Coordination Portal</h1>
<p>Demonstration website protected by Disaster Sentinel.</p>
<p><a href="about.html">About this portal</a></p></body></html>
""",
    "about.html": """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>About</title></head>
<body><h1>About</h1><p>This page lives in the Disaster Sentinel sandbox.</p></body></html>
""",
    "style.css": "body { font-family: sans-serif; margin: 2rem; color: #102030; }\n",
}
APP = {
    "settings.conf": "# Relief portal settings\nlisten_port = 8090\nmax_upload_mb = 8\nalert_email = ops@example.org\n",
    "config.ini": "[database]\npath = ../db/inventory.db\n[cache]\nfolder = ../cache\nttl_minutes = 30\n",
    "users.csv": "username,role\nanita,coordinator\nravi,volunteer\nmeera,administrator\n",
}
DOCS = {
    "incident-response-plan.txt": "Incident response plan\n1. Detect\n2. Contain\n3. Recover\n4. Report to CERT-In within 6 hours\n",
    "contacts.csv": "name,phone\nControl room,1070\nFire,101\nAmbulance,108\n",
    "evacuation-routes.txt": "Route A: Anna Salai to Guindy\nRoute B: OMR to Tambaram\n",
    "relief-budget-2026.csv": "item,amount_inr\nfood,250000\nwater,120000\nmedical,300000\n",
    "meeting-notes.txt": "Monsoon readiness meeting. Pumps checked. Shelters listed.\n",
    "supplies-inventory.txt": "Tarpaulins 400\nWater purifiers 120\nFirst aid kits 260\n",
}
CACHE = {"session-1.tmp": "cached session\n", "thumbs.db": "x" * 2048}
ITEMS = [("Tarpaulin", 400), ("Water purifier", 120), ("First aid kit", 260), ("Torch", 150), ("Blanket", 900)]


def port_open(port: int, host: str = "127.0.0.1", timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout):
            return True
    except OSError:
        return False


class Sandbox:
    def __init__(self, cfg: dict, state_dir: Path):
        sb = cfg["sandbox"]
        self.root = Path(sb["dir"]).resolve()
        self.state = state_dir
        self.pids = state_dir / "pids"
        self.pids.mkdir(parents=True, exist_ok=True)
        self.services = {
            "sandbox-web": int(sb.get("web_port", 8090)),
            "sandbox-web-standby": int(sb.get("standby_port", 8091)),
        }
        self.quota_mb = int(sb.get("quota_mb", 50))

    # Layout ------------------------------------------------------------------------

    @property
    def www(self) -> Path:
        return self.root / "www"

    def inside(self, path: Path) -> Path:
        resolved = path.resolve()
        if resolved != self.root and self.root not in resolved.parents:
            raise PermissionError(f"{path} is outside the sandbox")
        return resolved

    def _write_tree(self, folder: str, files: dict, wipe_extra: bool) -> None:
        base = self.root / folder
        base.mkdir(parents=True, exist_ok=True)
        if wipe_extra:
            for child in base.iterdir():
                if child.name not in files and child.is_file():
                    self.inside(child).unlink()
        for name, text in files.items():
            target = self.inside(base / name)
            if not target.exists() or target.read_text(errors="replace") != text:
                target.write_text(text)

    def _make_db(self) -> None:
        path = self.inside(self.root / "db" / "inventory.db")
        path.parent.mkdir(parents=True, exist_ok=True)
        for suffix in ("", "-wal", "-shm", "-journal"):
            Path(str(path) + suffix).unlink(missing_ok=True)
        conn = sqlite3.connect(path)
        with conn:
            conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, quantity INTEGER NOT NULL)")
            conn.execute("CREATE TABLE suppliers (id INTEGER PRIMARY KEY, name TEXT NOT NULL, city TEXT)")
            conn.executemany("INSERT INTO items (name, quantity) VALUES (?, ?)", ITEMS)
            conn.executemany("INSERT INTO suppliers (name, city) VALUES (?, ?)",
                             [("Coastal Supplies", "Chennai"), ("Hill Relief Traders", "Dehradun")])
        conn.close()

    def ensure(self) -> bool:
        """Create the sandbox the first time. Returns True when it was created now."""
        created = not (self.root / ".sentinel-sandbox").exists()
        if created:
            self.root.mkdir(parents=True, exist_ok=True)
            self._write_tree("www", SITE, wipe_extra=False)
            self._write_tree("app", APP, wipe_extra=False)
            self._write_tree("docs", DOCS, wipe_extra=False)
            self._write_tree("cache", CACHE, wipe_extra=False)
            self._make_db()
            (self.root / ".sentinel-sandbox").write_text("Disaster Sentinel demonstration sandbox. Safe to delete.\n")
        return created

    def reset(self) -> str:
        self.stop_simulated_processes()
        (self.state / "pause_until").unlink(missing_ok=True)
        self._write_tree("www", SITE, wipe_extra=True)
        self._write_tree("app", APP, wipe_extra=True)
        self._write_tree("docs", DOCS, wipe_extra=True)
        cache = self.root / "cache"
        if cache.exists():
            for child in cache.iterdir():
                if child.is_file():
                    self.inside(child).unlink()
        self._write_tree("cache", CACHE, wipe_extra=False)
        self._make_db()
        for name in self.services:
            if not self.is_running(name):
                self.start(name)
        return "The sandbox files, database and web servers are back to their original state."

    # Services ------------------------------------------------------------------------

    def _pid(self, name: str) -> int | None:
        try:
            return int((self.pids / f"{name}.pid").read_text())
        except (OSError, ValueError):
            return None

    def is_running(self, name: str) -> bool:
        pid = self._pid(name)
        if not pid:
            return False
        try:
            proc = psutil.Process(pid)
            return proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE and name in " ".join(proc.cmdline())
        except psutil.Error:
            return False

    def health(self, name: str) -> dict:
        running = self.is_running(name)
        listening = running and port_open(self.services[name])
        reason = None if listening else ("The process is not running" if not running else "The port is not answering")
        return {"status": "ok" if listening else "down", "reason": reason, "pid": self._pid(name) if running else None,
                "port": self.services[name]}

    def start(self, name: str) -> dict:
        if self.is_running(name):
            return self.health(name)
        proc = subprocess.Popen(
            [sys.executable, "-m", "sentinel.agent.sandbox_web", "--dir", str(self.www),
             "--port", str(self.services[name]), "--name", name],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
            env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)},
        )
        (self.pids / f"{name}.pid").write_text(str(proc.pid))
        for _ in range(40):
            if port_open(self.services[name], timeout=0.3):
                break
            time.sleep(0.1)
        return self.health(name)

    def stop(self, name: str) -> None:
        pid = self._pid(name)
        if pid and self.is_running(name):
            try:
                os.kill(pid, signal.SIGTERM)
                psutil.Process(pid).wait(5)
            except (psutil.Error, OSError):
                pass
        (self.pids / f"{name}.pid").unlink(missing_ok=True)

    def start_all(self) -> None:
        for name in self.services:
            self.start(name)

    def stop_all(self) -> None:
        for name in self.services:
            self.stop(name)
        self.stop_simulated_processes()

    def restart(self, name: str) -> dict:
        self.stop(name)
        return self.start(name)

    def stop_simulated_processes(self) -> int:
        stopped = 0
        for proc in psutil.process_iter(["pid", "cmdline"]):
            cmd = " ".join(proc.info.get("cmdline") or [])
            if CPU_MARKER in cmd or MINER_MARKER in cmd:
                try:
                    proc.kill()
                    stopped += 1
                except psutil.Error:
                    pass
        return stopped

    # Simulations ----------------------------------------------------------------------

    def simulate(self, scenario: str) -> str:
        if scenario not in SCENARIOS or scenario == "natural_disaster":
            raise ValueError(f"{scenario} is not a node simulation")
        return getattr(self, f"_sim_{scenario}")()

    def _sim_reset(self) -> str:
        return self.reset()

    def _sim_file_deletion(self) -> str:
        removed = []
        for rel in ("www/index.html", "app/config.ini"):
            p = self.inside(self.root / rel)
            if p.exists():
                p.unlink()
                removed.append(rel)
        return f"Deleted {', '.join(removed) or 'nothing (already gone)'} in the sandbox."

    def _sim_file_corruption(self) -> str:
        p = self.inside(self.root / "app" / "settings.conf")
        p.write_text("# settings\nlisten_port = 8090\n@@@@ damaged block @@@@ #### 0000 0000 0000\nmax_upload_mb = \n")
        return "Overwrote app/settings.conf with damaged content in the sandbox."

    def _sim_service_failure(self) -> str:
        pid = self._pid("sandbox-web")
        if pid and self.is_running("sandbox-web"):
            os.kill(pid, signal.SIGKILL)
            return f"Crashed the sandbox web server (pid {pid}) with SIGKILL."
        return "The sandbox web server was already stopped."

    def _sim_high_cpu(self) -> str:
        workers = min(os.cpu_count() or 2, 8)
        code = "import os,time\nos.nice(19)\nend=time.time()+90\nwhile time.time()<end: pass\n"
        for _ in range(workers):
            subprocess.Popen([sys.executable, "-c", code, CPU_MARKER], start_new_session=True,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return f"Started {workers} busy processes ({CPU_MARKER}) at the lowest priority. They stop by themselves after 90 seconds."

    def _sim_high_disk(self) -> str:
        target = self.inside(self.root / "cache" / "simulated-fill.bin")
        size_mb = int(self.quota_mb * 1.3)
        block = b"\0" * 1048576
        with open(target, "wb") as fh:
            for _ in range(size_mb):
                fh.write(block)
        return f"Wrote {size_mb} MB into the sandbox cache, past its {self.quota_mb} MB limit."

    def _sim_network_disconnection(self) -> str:
        until = time.time() + 90
        (self.state / "pause_until").write_text(str(until))
        return "Cut this node off from the server for 90 seconds. Telemetry is kept on disk meanwhile."

    def _sim_ransomware(self) -> str:
        changed = []
        for folder in ("docs", "app"):
            for p in sorted((self.root / folder).iterdir()):
                if not p.is_file() or p.suffix == ".locked" or p.name == "config.ini":
                    continue
                p = self.inside(p)
                data = p.read_bytes()
                p.with_name(p.name + ".locked").write_bytes(os.urandom(max(len(data), 512)))
                p.unlink()
                changed.append(f"{folder}/{p.name}")
        note = self.inside(self.root / "docs" / "README_RESTORE_FILES.txt")
        note.write_text("SIMULATION by Disaster Sentinel. This is not a real attack.\n"
                        "Your files have been encrypted. Pay 1 bitcoin to decrypt them.\n")
        return f"Scrambled and renamed {len(changed)} sandbox files to .locked and left a ransom note."

    def _sim_suspicious_process(self) -> str:
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(900)", MINER_MARKER, "--pool",
             "stratum+tcp://pool.invalid:3333"],
            start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        return f"Started a harmless sleeping process (pid {proc.pid}) whose command line looks like a crypto miner."

    def _sim_database_failure(self) -> str:
        path = self.inside(self.root / "db" / "inventory.db")
        with open(path, "r+b") as fh:
            fh.write(b"\0" * 100)
        return "Overwrote the first 100 bytes of the sandbox inventory database."

    def describe(self) -> dict:
        return {"dir": str(self.root), "services": {n: self.health(n)["status"] for n in self.services},
                "quota_mb": self.quota_mb}


def scenario_list() -> list[dict]:
    return [{"id": k, "title": v[0], "description": v[1]} for k, v in SCENARIOS.items()]


if __name__ == "__main__":
    print(json.dumps(scenario_list(), indent=2))
