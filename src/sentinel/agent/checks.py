"""Resource checks on the node (brief sections 2 and 4).

Each check returns a resource: what it is, its status, and plain details. Statuses:

    ok          working as expected
    missing     a protected file or database is gone
    corrupted   a file differs from its known-good copy, or a database fails its check
    down        a service, website or network target does not answer
    degraded    storage over its limit, or backups stale
    suspicious  a process matches a malicious pattern
    alert       ransomware indicators
    unknown     the check could not run here (for example no systemd in a container)
"""
from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psutil

from .dataguard import DataGuard, parse_time
from .sandbox import CPU_MARKER, Sandbox

DEFAULT_SUSPICIOUS = [
    r"stratum\+tcp://", r"\bxmrig\b", r"\bminerd\b", r"\bcpuminer\b", r"kdevtmpfsi", r"\bkinsing\b",
    r"cryptonight", r"sentinel-sim-miner", r"/dev/tcp/\d", r"\bnc(at)?\b.*\s-e\s",
]
TEMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
PROTECTED_PROCESSES = {"systemd", "init", "sshd", "dbus-daemon", "Xorg", "gnome-shell", "dockerd", "containerd"}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def resource(kind: str, name: str, status: str, target: str | None = None, critical: bool = False,
             **detail) -> dict:
    return {"kind": kind, "name": name[:255], "status": status, "target": target, "critical": critical,
            "detail": {k: v for k, v in detail.items() if v is not None}, "checked_at": utcnow()}


class Checker:
    def __init__(self, cfg: dict, guard: DataGuard | None, sandbox: Sandbox | None):
        self.cfg = cfg
        self.guard = guard
        self.sandbox = sandbox
        self.state = Path(cfg.get("state_dir", "/var/lib/sentinel/state"))
        self.services = cfg.get("services", [])
        self.urls = cfg.get("urls", [])
        self.network = cfg.get("network", [])
        self.storage = cfg.get("storage", [])
        patterns = cfg.get("suspicious_patterns", DEFAULT_SUSPICIOUS)
        self.suspicious = [re.compile(p, re.I) for p in patterns]
        self.backup_every = float(cfg.get("backup_every_s", 3600))
        self._procs: dict[int, psutil.Process] = {}
        self._flagged: set[str] = set()
        self.top: list[dict] = []
        self.process_count = 0
        self.net_ms: float | None = None

    # Files and databases -------------------------------------------------------------

    def files(self) -> list[dict]:
        if not self.guard:
            return []
        out = []
        for s in self.guard.file_states():
            critical = self.guard.is_critical(s["path"])
            name = s["path"]
            if s["status"] == "ok":
                out.append(resource("file", name, "ok", s["path"], critical))
            elif s["status"] == "missing":
                out.append(resource("file", name, "missing", s["path"], critical, reason="The file is gone"))
            else:
                out.append(resource("file", name, "corrupted", s["path"], critical,
                                    reason="The content differs from the known-good copy",
                                    expected=s["expected"][:16], actual=(s.get("actual") or "")[:16]))
        found = self.guard.ransomware_indicators()
        out.append(resource(
            "security", "ransomware", "alert" if found["alert"] else "ok", None, True,
            indicators=found["indicators"], files=found["files"][:200], score=found["score"],
        ))
        return out

    def databases(self) -> list[dict]:
        if not self.guard:
            return []
        out = []
        for db in self.guard.databases:
            state = self.guard.database_state(db)
            status = "ok" if state["status"] == "ok" else state["status"]
            out.append(resource("database", db["name"], status, db["path"], db["critical"],
                                reason=state.get("reason"), tables=state.get("tables")))
        return out

    # Services, websites and network -------------------------------------------------------

    def _systemd(self, unit: str) -> tuple[str, str | None]:
        if not shutil.which("systemctl"):
            return "unknown", "systemctl is not available here"
        try:
            out = subprocess.run(["systemctl", "is-active", "--", unit], capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return "unknown", str(exc)
        state = out.stdout.strip()
        if state == "active":
            return "ok", None
        if state in {"inactive", "failed", "deactivating"}:
            return "down", f"systemd reports {state}"
        return "unknown", f"systemd reports {state or 'nothing'}"

    def service_checks(self) -> list[dict]:
        out = []
        for svc in self.services:
            name = svc["name"]
            kind = svc.get("type", "systemd")
            if kind == "sandbox" and self.sandbox:
                h = self.sandbox.health(name)
                out.append(resource("service", name, h["status"], f"127.0.0.1:{h['port']}", bool(svc.get("critical")),
                                    reason=h["reason"], pid=h["pid"], manager="sandbox"))
            elif kind == "tcp":
                status, reason = ("ok", None) if self._tcp(svc["host"], int(svc["port"]))[0] else ("down", "No answer")
                out.append(resource("service", name, status, f"{svc['host']}:{svc['port']}", bool(svc.get("critical")),
                                    reason=reason, manager="tcp"))
            else:
                status, reason = self._systemd(svc.get("unit", name))
                out.append(resource("service", name, status, svc.get("unit", name), bool(svc.get("critical")),
                                    reason=reason, manager="systemd"))
        return out

    def active_endpoint(self, url_cfg: dict) -> str:
        try:
            chosen = json.loads((self.state / "active_endpoints.json").read_text()).get(url_cfg["name"])
        except (OSError, ValueError):
            chosen = None
        endpoints = url_cfg["endpoints"]
        return chosen if chosen in endpoints else endpoints[0]

    @staticmethod
    def http_ok(url: str, timeout: float = 3.0) -> tuple[bool, str | None, float | None]:
        started = time.monotonic()
        try:
            with urllib.request.urlopen(url, timeout=timeout) as reply:
                ok = 200 <= reply.status < 400
                return ok, None if ok else f"HTTP {reply.status}", (time.monotonic() - started) * 1000
        except urllib.error.HTTPError as exc:
            return False, f"HTTP {exc.code}", None
        except (urllib.error.URLError, OSError) as exc:
            return False, str(getattr(exc, "reason", exc)), None

    def url_checks(self) -> list[dict]:
        out = []
        for u in self.urls:
            active = self.active_endpoint(u)
            ok, reason, ms = self.http_ok(active)
            standby = [e for e in u["endpoints"] if e != active]
            out.append(resource(
                "url", u["name"], "ok" if ok else "down", active, bool(u.get("critical")), reason=reason,
                latency_ms=round(ms, 1) if ms else None, depends_on=u.get("depends_on"),
                root=str(Path(u["root"]).resolve()) if u.get("root") else None,
                fallbacks=len(standby), standby=standby,
            ))
        return out

    @staticmethod
    def _tcp(host: str, port: int, timeout: float = 3.0) -> tuple[bool, float | None]:
        started = time.monotonic()
        try:
            with socket.create_connection((host, port), timeout):
                return True, (time.monotonic() - started) * 1000
        except OSError:
            return False, None

    def network_checks(self, paused: bool) -> list[dict]:
        out = []
        for n in self.network:
            target = f"{n['host']}:{n['port']}"
            if paused and n.get("server"):
                out.append(resource("network", n["name"], "down", target, bool(n.get("critical")),
                                    reason="Simulated disconnection"))
                continue
            ok, ms = self._tcp(n["host"], int(n["port"]))
            if n.get("server"):
                self.net_ms = round(ms, 1) if ms else None
            out.append(resource("network", n["name"], "ok" if ok else "down", target, bool(n.get("critical")),
                                reason=None if ok else "No connection", latency_ms=round(ms, 1) if ms else None))
        return out

    def storage_checks(self) -> list[dict]:
        out = []
        for s in self.storage:
            root = Path(s["path"])
            used = sum(f.stat().st_size for f in root.rglob("*") if f.is_file() and not f.is_symlink()) if root.exists() else 0
            mb = round(used / 1048576, 1)
            quota = float(s["quota_mb"])
            status = "degraded" if mb > quota else "ok"
            out.append(resource("storage", s["name"], status, str(root), bool(s.get("critical")),
                                used_mb=mb, quota_mb=quota,
                                reason=f"{mb} MB used, over the {quota:.0f} MB limit" if status != "ok" else None))
        return out

    # Processes -------------------------------------------------------------------------

    def process_checks(self) -> list[dict]:
        out = []
        seen = set()
        rows = []
        for proc in psutil.process_iter(["pid", "name", "username", "cmdline", "exe"]):
            pid = proc.info["pid"]
            seen.add(pid)
            cached = self._procs.setdefault(pid, proc)
            try:
                cpu = cached.cpu_percent(None)
                mem = cached.memory_percent()
            except psutil.Error:
                continue
            cmd = " ".join(proc.info.get("cmdline") or [])[:400]
            name = proc.info.get("name") or "?"
            label = CPU_MARKER if CPU_MARKER in cmd else name
            rows.append({"pid": pid, "name": label, "user": proc.info.get("username"), "cpu": round(cpu, 1),
                         "mem": round(mem, 1)})
            reason = None
            for rx in self.suspicious:
                if rx.search(cmd) or rx.search(name):
                    reason = f"Command line matches the pattern {rx.pattern}"
                    break
            exe = proc.info.get("exe") or ""
            if not reason and exe.startswith(TEMP_DIRS):
                reason = f"Runs from a temporary folder: {exe}"
            if not reason and exe.endswith(" (deleted)"):
                reason = "Its program file was deleted after it started"
            if reason:
                out.append(resource("process", f"{name} (pid {pid})", "suspicious", cmd[:200], True,
                                    reason=reason, pid=pid, process=name, user=proc.info.get("username")))
        for pid in list(self._procs):
            if pid not in seen:
                del self._procs[pid]
        # A flagged process that has exited is reported once more as cleared.
        now_flagged = {r["name"] for r in out}
        for name in self._flagged - now_flagged:
            out.append(resource("process", name, "ok", None, True, reason="The process has exited"))
        self._flagged = now_flagged
        rows.sort(key=lambda r: r["cpu"], reverse=True)
        self.top = rows[:6]
        self.process_count = len(rows)
        return out

    def backup_check(self) -> list[dict]:
        if not self.guard:
            return []
        rows = self.guard.catalog()
        if not rows:
            return [resource("backup", "backups", "missing", str(self.guard.primary), True,
                             reason="No backup exists yet")]
        latest = rows[-1]
        clean = [b for b in rows if b["clean"]]
        age = datetime.now(timezone.utc) - parse_time(latest["created_at"])
        problems = []
        if not clean:
            problems.append("No clean backup exists")
        if age > timedelta(seconds=self.backup_every * 2 + 120):
            problems.append(f"The newest backup is {int(age.total_seconds() // 60)} minutes old")
        bad = [r for r in self.guard.catalog_rows() if r.get("verify_ok") is False]
        if bad:
            problems.append(f"{len(bad)} backup copies failed their checksum")
        if self.guard.offsite and not latest.get("offsite"):
            problems.append("The newest backup has no copy on separate storage")
        return [resource("backup", "backups", "degraded" if problems else "ok", str(self.guard.primary), True,
                         reason="; ".join(problems) or None, count=len(rows), latest=latest["created_at"],
                         latest_clean=clean[-1]["created_at"] if clean else None,
                         offsite=str(self.guard.offsite) if self.guard.offsite else None)]

    def run(self, paused: bool = False) -> list[dict]:
        out: list[dict] = []
        for check in (self.files, self.databases, self.service_checks, self.url_checks,
                      lambda: self.network_checks(paused), self.storage_checks, self.process_checks,
                      self.backup_check):
            try:
                out.extend(check())
            except Exception as exc:  # One broken check must not hide the others.
                out.append(resource("check", getattr(check, "__name__", "check"), "unknown", None,
                                    reason=f"Check failed: {exc}"))
        return out
