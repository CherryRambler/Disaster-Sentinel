"""Data protection on the node: backups, integrity checks and verified restore (brief sections 4, 5 and 10).

Rules this module follows, from the brief:

* Search the backup catalogue before restoring, and pick the latest *valid* copy.
* A copy is valid only if its archive still matches the SHA-256 recorded when it was
  made, it was taken before the incident, it was scanned clean when it was made, and
  the file inside matches the known-good fingerprint (the baseline). The last check is
  what stops an infected or corrupted file being restored over a damaged one.
* The damaged copy is moved to quarantine first, never deleted, so it stays as evidence.
* Every restore is verified by hashing the file on disk afterwards.
* If no valid copy exists, the result says so plainly. Nothing claims a file was
  recovered without a verified copy.

Backups are written to two places: the primary folder and a separate folder that
stands in for separate storage (another disk, a network share or a cloud bucket
mounted on the node). If the primary copy is damaged, the separate copy is used.

    python -m sentinel.agent.dataguard --config agent.json backup|verify|status|baseline
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import os
import re
import shutil
import sqlite3
import tarfile
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

MANIFEST = "__sentinel__/manifest.json"
DB_PREFIX = "__sentinel__/db/"
DEFAULT_EXTENSIONS = [".locked", ".encrypted", ".enc", ".crypt", ".crypted", ".ransom", ".pay"]
NOTE_PATTERN = re.compile(r"(readme|how|restore|decrypt|recover|ransom).*(files|decrypt|restore|recover)", re.I)
PROTECTED_SYSTEM = ("/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/proc", "/root", "/sbin",
                    "/sys", "/usr", "/var", "/var/log", "/var/lib")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while block := fh.read(chunk):
            digest.update(block)
    return digest.hexdigest()


def entropy(data: bytes) -> float:
    """Bits per byte. Encrypted or compressed data is close to 8, text is around 4 to 5."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


@dataclass
class Outcome:
    exit_code: int
    output: str
    verified: bool | None = None
    verification: str = ""
    details: dict = field(default_factory=dict)
    dry_run: bool = False

    def as_result(self) -> dict:
        return {"exit_code": self.exit_code, "dry_run": self.dry_run, "output": self.output[-20000:],
                "verified": self.verified, "verification": self.verification[:2000],
                "details": self.details}


class DataGuard:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.state = Path(cfg.get("state_dir", "/var/lib/sentinel/state"))
        self.protected = [
            {"path": str(Path(p["path"]).resolve()), "critical": bool(p.get("critical", False))}
            for p in cfg.get("protected", [])
        ]
        self.databases = [
            {"name": d["name"], "path": str(Path(d["path"]).resolve()), "critical": bool(d.get("critical", False))}
            for d in cfg.get("databases", []) if d.get("type", "sqlite") == "sqlite"
        ]
        self.primary = Path(cfg.get("backup_dir", self.state / "backups"))
        self.offsite = Path(cfg["offsite_dir"]) if cfg.get("offsite_dir") else None
        self.keep = int(cfg.get("keep_backups", 7))
        self.cache_dirs = [str(Path(p).resolve()) for p in cfg.get("cache_dirs", [])]
        self.extensions = [e.lower() for e in cfg.get("ransomware_extensions", DEFAULT_EXTENSIONS)]
        self.dry_run = cfg.get("data_mode", "enforce") != "enforce"
        self._hash_cache: dict[str, tuple[int, int, str]] = {}
        for d in (self.state, self.primary, self.state / "quarantine", self.state / "evidence"):
            d.mkdir(parents=True, exist_ok=True)
        if self.offsite:
            self.offsite.mkdir(parents=True, exist_ok=True)

    # Paths -----------------------------------------------------------------------

    def protected_files(self) -> list[Path]:
        files: list[Path] = []
        for entry in self.protected:
            root = Path(entry["path"])
            if root.is_file():
                files.append(root)
            elif root.is_dir():
                for path in sorted(root.rglob("*")):
                    if path.is_file() and not path.is_symlink():
                        files.append(path)
        return files

    def is_protected(self, path: str | Path) -> bool:
        p = str(Path(path).resolve())
        return any(p == e["path"] or p.startswith(e["path"].rstrip("/") + "/") for e in self.protected)

    def is_critical(self, path: str) -> bool:
        return any(e["critical"] and (path == e["path"] or path.startswith(e["path"].rstrip("/") + "/"))
                   for e in self.protected)

    def fingerprint(self, path: Path) -> str:
        stat = path.stat()
        key = str(path)
        cached = self._hash_cache.get(key)
        if cached and cached[0] == stat.st_size and cached[1] == stat.st_mtime_ns:
            return cached[2]
        digest = sha256_file(path)
        self._hash_cache[key] = (stat.st_size, stat.st_mtime_ns, digest)
        return digest

    # Baseline: the known-good fingerprint of every protected file -------------------

    @property
    def baseline_path(self) -> Path:
        return self.state / "baseline.json"

    def baseline(self) -> dict:
        try:
            return json.loads(self.baseline_path.read_text())
        except (OSError, ValueError):
            return {"files": {}}

    def write_baseline(self, reason: str) -> dict:
        files = {str(p): {"sha256": self.fingerprint(p), "size": p.stat().st_size} for p in self.protected_files()
                 if not self._looks_ransomed(p)}
        data = {"created_at": iso(utcnow()), "reason": reason, "files": files}
        tmp = self.baseline_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=1))
        tmp.replace(self.baseline_path)
        return data

    def ensure_baseline(self) -> None:
        if not self.baseline_path.exists():
            self.write_baseline("first start")

    def accept_baseline(self) -> Outcome:
        indicators = self.ransomware_indicators()
        if indicators["alert"]:
            return Outcome(1, "Refused: ransomware indicators are present, so the current files cannot be "
                              "accepted as known-good. " + "; ".join(indicators["indicators"]), verified=False,
                           verification="Baseline unchanged")
        data = self.write_baseline("accepted by an administrator")
        return Outcome(0, f"Accepted {len(data['files'])} protected files as the new known-good copy.",
                       verified=True, verification=f"Baseline holds {len(data['files'])} fingerprints")

    def file_states(self) -> list[dict]:
        """Compare every protected file with the baseline."""
        base = self.baseline()["files"]
        out = []
        present = {str(p): p for p in self.protected_files()}
        for path, info in sorted(base.items()):
            p = present.get(path)
            if p is None:
                out.append({"path": path, "status": "missing", "expected": info["sha256"]})
                continue
            try:
                current = self.fingerprint(p)
            except OSError as exc:
                out.append({"path": path, "status": "missing", "expected": info["sha256"], "reason": str(exc)})
                continue
            status = "ok" if current == info["sha256"] else "corrupted"
            out.append({"path": path, "status": status, "expected": info["sha256"], "actual": current})
        return out

    # Ransomware indicators ---------------------------------------------------------

    def _looks_ransomed(self, path: Path) -> bool:
        return path.suffix.lower() in self.extensions or bool(NOTE_PATTERN.search(path.name))

    def ransomware_indicators(self) -> dict:
        notes, renamed, scrambled = [], [], []
        files = self.protected_files()
        for p in files:
            if NOTE_PATTERN.search(p.name) and p.suffix.lower() in {".txt", ".html", ".hta", ".md", ""}:
                notes.append(str(p))
            elif p.suffix.lower() in self.extensions:
                renamed.append(str(p))
        for state in self.file_states():
            if state["status"] != "corrupted":
                continue
            try:
                with open(state["path"], "rb") as fh:
                    if entropy(fh.read(4096)) > 7.2:
                        scrambled.append(state["path"])
            except OSError:
                continue
        changed = [s for s in self.file_states() if s["status"] != "ok"]
        score = 0
        indicators = []
        if notes:
            score += 2
            indicators.append(f"Ransom note found: {Path(notes[0]).name}")
        if renamed:
            score += 2
            indicators.append(f"{len(renamed)} files renamed with an encryption extension such as {Path(renamed[0]).suffix}")
        if len(scrambled) >= 2:
            score += 2
            indicators.append(f"{len(scrambled)} files now look encrypted (random-looking content)")
        if len(changed) >= 3:
            score += 1
            indicators.append(f"{len(changed)} protected files changed or disappeared at once")
        return {"alert": score >= 3, "score": score, "indicators": indicators,
                "notes": notes, "renamed": renamed, "scrambled": scrambled,
                "files": sorted({s["path"] for s in changed} | set(renamed))}

    # Catalogue ---------------------------------------------------------------------

    @property
    def catalog_path(self) -> Path:
        return self.state / "catalog.json"

    def catalog(self) -> list[dict]:
        try:
            return json.loads(self.catalog_path.read_text())
        except (OSError, ValueError):
            return []

    def _save_catalog(self, items: list[dict]) -> None:
        tmp = self.catalog_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(items, indent=1))
        tmp.replace(self.catalog_path)

    def catalog_rows(self) -> list[dict]:
        """The catalogue as the server stores it: one row per copy."""
        rows = []
        for b in self.catalog():
            for location in ("primary", "offsite"):
                copy = b.get(location)
                if not copy:
                    continue
                rows.append({
                    "backup_id": b["id"], "location": location, "path": copy["path"],
                    "created_at": b["created_at"], "sha256": b["sha256"], "size_bytes": b["size"],
                    "files": b["files"], "databases": b.get("databases", []), "reason": b.get("reason"),
                    "clean": b["clean"], "clean_note": b.get("clean_note"),
                    "verified_at": copy.get("verified_at"), "verify_ok": copy.get("verify_ok"),
                    "present": copy.get("present", True),
                })
        return rows

    # Backup ------------------------------------------------------------------------

    def _snapshot_db(self, db: dict, out: Path) -> dict | None:
        source = Path(db["path"])
        if not source.exists():
            return None
        try:
            src = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
            dst = sqlite3.connect(out)
            with dst:
                src.backup(dst)
            check = dst.execute("PRAGMA integrity_check").fetchone()[0]
            tables = [r[0] for r in dst.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            rows = {t: dst.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0] for t in tables}
            src.close()
            dst.close()
        except sqlite3.DatabaseError:
            return None
        if check != "ok":
            return None
        return {"sha256": sha256_file(out), "tables": len(tables), "rows": rows}

    def create_backup(self, reason: str = "scheduled") -> Outcome:
        if self.dry_run:
            return Outcome(0, "DRY RUN: would back up the protected files.", dry_run=True)
        files = self.protected_files()
        if not files and not self.databases:
            return Outcome(78, "No protected files or databases are configured, so there is nothing to back up.",
                           verified=False, verification="Nothing backed up")
        indicators = self.ransomware_indicators()
        states = {s["path"]: s["status"] for s in self.file_states()}
        damaged = [p for p, s in states.items() if s != "ok"]
        clean = not indicators["alert"]
        note = ("Scanned clean when made" if clean and not damaged else
                "Not clean: " + "; ".join(indicators["indicators"]) if not clean else
                f"Taken while {len(damaged)} protected files differed from their known-good copy. "
                "Those files are never restored from this backup.")
        stamp = utcnow()
        backup_id = stamp.strftime("%Y%m%dT%H%M%S%fZ")
        archive = self.primary / f"backup-{backup_id}.tar.gz"
        manifest: dict = {"backup_id": backup_id, "created_at": iso(stamp), "reason": reason,
                          "clean": clean, "files": {}, "databases": {}}
        with tempfile.TemporaryDirectory(dir=self.state) as tmp:
            with tarfile.open(archive, "w:gz") as tar:
                for p in files:
                    if self._looks_ransomed(p):
                        continue
                    digest = self.fingerprint(p)
                    stat = p.stat()
                    manifest["files"][str(p)] = {"sha256": digest, "size": stat.st_size,
                                                 "mode": stat.st_mode & 0o777}
                    tar.add(p, arcname=str(p).lstrip("/"), recursive=False)
                for db in self.databases:
                    snap = Path(tmp) / f"{db['name']}.sqlite"
                    info = self._snapshot_db(db, snap)
                    if info:
                        manifest["databases"][db["name"]] = info
                        tar.add(snap, arcname=DB_PREFIX + f"{db['name']}.sqlite")
                raw = json.dumps(manifest, indent=1).encode()
                member = tarfile.TarInfo(MANIFEST)
                member.size = len(raw)
                member.mtime = int(time.time())
                tar.addfile(member, io.BytesIO(raw))
        digest = sha256_file(archive)
        Path(f"{archive}.sha256").write_text(f"{digest}  {archive.name}\n")
        entry = {
            "id": backup_id, "created_at": iso(stamp), "reason": reason, "files": len(manifest["files"]),
            "databases": sorted(manifest["databases"]), "sha256": digest, "size": archive.stat().st_size,
            "clean": clean, "clean_note": note,
            "primary": {"path": str(archive), "verified_at": iso(utcnow()), "verify_ok": True, "present": True},
        }
        lines = [f"Backup {backup_id} written to {archive} ({entry['size']} bytes, {entry['files']} files"
                 f"{', databases: ' + ', '.join(entry['databases']) if entry['databases'] else ''})",
                 f"SHA-256 {digest}", note]
        verified = True
        if self.offsite:
            copy = self.offsite / archive.name
            shutil.copy2(archive, copy)
            Path(f"{copy}.sha256").write_text(f"{digest}  {copy.name}\n")
            ok = sha256_file(copy) == digest
            entry["offsite"] = {"path": str(copy), "verified_at": iso(utcnow()), "verify_ok": ok, "present": True}
            lines.append(f"Copied to separate storage at {copy}: {'verified' if ok else 'CHECKSUM MISMATCH'}")
            verified = verified and ok
        items = self.catalog()
        items.append(entry)
        items = self._rotate(items, lines)
        self._save_catalog(items)
        return Outcome(0, "\n".join(lines), verified=verified,
                       verification=f"Archive SHA-256 matches in {'both locations' if self.offsite else 'the backup folder'}",
                       details={"backup_id": backup_id, "clean": clean})

    def _rotate(self, items: list[dict], lines: list[str]) -> list[dict]:
        """Keep the newest copies, and always keep the newest clean one even if it is older."""
        items.sort(key=lambda b: b["created_at"])
        keep = items[-self.keep:]
        clean = [b for b in items if b["clean"]]
        if clean and clean[-1] not in keep:
            keep = [clean[-1], *keep[-(self.keep - 1):]] if self.keep > 1 else [clean[-1]]
        for b in items:
            if b in keep:
                continue
            for location in ("primary", "offsite"):
                copy = b.get(location)
                if copy:
                    Path(copy["path"]).unlink(missing_ok=True)
                    Path(copy["path"] + ".sha256").unlink(missing_ok=True)
            lines.append(f"Removed old backup {b['id']} (keeping the newest {self.keep} and the newest clean one)")
        return sorted(keep, key=lambda b: b["created_at"])

    def verify_backups(self) -> Outcome:
        items = self.catalog()
        if not items:
            return Outcome(1, "No backups exist yet.", verified=False, verification="No backups to verify")
        lines, bad = [], 0
        for b in items:
            for location in ("primary", "offsite"):
                copy = b.get(location)
                if not copy:
                    continue
                path = Path(copy["path"])
                if not path.exists():
                    copy.update(present=False, verify_ok=False, verified_at=iso(utcnow()))
                    lines.append(f"{b['id']} {location}: MISSING")
                    bad += 1
                    continue
                ok = sha256_file(path) == b["sha256"]
                copy.update(present=True, verify_ok=ok, verified_at=iso(utcnow()))
                lines.append(f"{b['id']} {location}: {'OK' if ok else 'CHECKSUM MISMATCH'}")
                bad += 0 if ok else 1
        self._save_catalog(items)
        total = sum(1 for b in items for loc in ("primary", "offsite") if b.get(loc))
        return Outcome(0 if not bad else 1, "\n".join(lines), verified=bad == 0,
                       verification=f"{total - bad} of {total} backup copies match their SHA-256")

    # Choosing a backup ---------------------------------------------------------------

    def _open_valid(self, b: dict) -> tuple[Path, str] | None:
        """Return a copy of this backup whose checksum still matches, preferring the primary."""
        for location in ("primary", "offsite"):
            copy = b.get(location)
            if not copy:
                continue
            path = Path(copy["path"])
            if path.exists() and sha256_file(path) == b["sha256"]:
                return path, location
        return None

    @staticmethod
    def _manifest(path: Path) -> dict:
        with tarfile.open(path, "r:gz") as tar:
            return json.loads(tar.extractfile(MANIFEST).read())

    def candidates(self, before: datetime | None) -> list[tuple[dict, Path, str, dict]]:
        out = []
        for b in sorted(self.catalog(), key=lambda b: b["created_at"], reverse=True):
            if before and parse_time(b["created_at"]) >= before:
                continue
            if not b["clean"]:
                continue
            found = self._open_valid(b)
            if not found:
                continue
            path, location = found
            try:
                manifest = self._manifest(path)
            except (tarfile.TarError, KeyError, ValueError):
                continue
            out.append((b, path, location, manifest))
        return out

    # Restore -------------------------------------------------------------------------

    def _quarantine(self, path: Path, label: str) -> Path:
        dest = self.state / "quarantine" / label / str(path).lstrip("/")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(path), dest)
        return dest

    def restore_files(self, files: list[str] | None, before: datetime | None) -> Outcome:
        base = self.baseline()["files"]
        if files:
            targets = [str(Path(f).resolve()) for f in files if self.is_protected(f)]
            targets = [t for t in targets if t in base or not Path(t).exists()]
        else:
            targets = [s["path"] for s in self.file_states() if s["status"] != "ok"]
        # Encrypted copies such as report.txt.locked point back to report.txt.
        expanded = []
        for t in targets:
            p = Path(t)
            if p.suffix.lower() in self.extensions and str(p.with_suffix("")) in base:
                expanded.append(str(p.with_suffix("")))
            elif t in base:
                expanded.append(t)
        targets = sorted(set(expanded))
        if not targets:
            return Outcome(0, "Every protected file already matches its known-good copy. Nothing to restore.",
                           verified=True, verification="All protected files match the baseline")
        if self.dry_run:
            return Outcome(0, f"DRY RUN: would restore {len(targets)} files.", dry_run=True)

        options = self.candidates(before)
        label = utcnow().strftime("%Y%m%dT%H%M%SZ")
        restored, failed, lines = [], [], []
        lines.append(f"Searched {len(self.catalog())} backups; {len(options)} are clean, intact and "
                     f"older than the incident{f' ({before.isoformat()})' if before else ''}.")
        for target in targets:
            want = base.get(target, {}).get("sha256")
            source = None
            for b, path, location, manifest in options:
                entry = manifest["files"].get(target)
                if entry and (want is None or entry["sha256"] == want):
                    source = (b, path, location, entry)
                    break
            if source is None:
                failed.append(target)
                lines.append(f"NOT RECOVERED {target}: no verified clean backup holds a good copy, "
                             "so it cannot be restored from backups.")
                continue
            b, path, location, entry = source
            with tarfile.open(path, "r:gz") as tar:
                data = tar.extractfile(target.lstrip("/")).read()
            if hashlib.sha256(data).hexdigest() != entry["sha256"]:
                failed.append(target)
                lines.append(f"NOT RECOVERED {target}: the copy in backup {b['id']} did not match its fingerprint.")
                continue
            dest = Path(target)
            if dest.exists():
                kept = self._quarantine(dest, label)
                lines.append(f"Kept the damaged copy as evidence: {kept}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_name(f".{dest.name}.restoring")
            tmp.write_bytes(data)
            os.chmod(tmp, entry.get("mode", 0o644))
            os.replace(tmp, dest)
            self._hash_cache.pop(str(dest), None)
            ok = sha256_file(dest) == entry["sha256"]
            (restored if ok else failed).append(target)
            lines.append(f"{'Restored' if ok else 'FAILED to verify'} {target} from backup {b['id']} "
                         f"({'separate storage' if location == 'offsite' else 'backup folder'}), SHA-256 "
                         f"{entry['sha256'][:16]}{'' if ok else ' (mismatch after writing)'}")
        verified = not failed
        summary = (f"{len(restored)} of {len(targets)} files restored and verified by SHA-256."
                   if restored else "No files were restored.")
        if failed:
            summary += f" {len(failed)} could not be recovered from backups."
        return Outcome(0 if verified else 1, "\n".join([summary, *lines]), verified=verified,
                       verification=summary, details={"restored": restored, "failed": failed})

    def database_state(self, db: dict) -> dict:
        path = Path(db["path"])
        if not path.exists():
            return {"status": "missing", "reason": "The database file is missing"}
        try:
            conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2)
            check = conn.execute("PRAGMA integrity_check").fetchone()[0]
            tables = conn.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0]
            conn.close()
        except sqlite3.DatabaseError as exc:
            return {"status": "corrupted", "reason": str(exc)}
        if check != "ok":
            return {"status": "corrupted", "reason": f"Integrity check: {check}"}
        if tables == 0:
            return {"status": "corrupted", "reason": "The database has no tables"}
        return {"status": "ok", "tables": tables}

    def restore_database(self, name: str, before: datetime | None) -> Outcome:
        db = next((d for d in self.databases if d["name"] == name), None)
        if db is None:
            return Outcome(65, f"{name} is not a database this node protects.", verified=False,
                           verification="Unknown database")
        if self.dry_run:
            return Outcome(0, f"DRY RUN: would restore database {name}.", dry_run=True)
        state = self.database_state(db)
        lines = [f"Database {name} before restore: {state['status']}"
                 + (f" ({state.get('reason')})" if state.get("reason") else "")]
        for b, path, location, manifest in self.candidates(before):
            info = manifest.get("databases", {}).get(name)
            if not info:
                continue
            with tarfile.open(path, "r:gz") as tar:
                data = tar.extractfile(DB_PREFIX + f"{name}.sqlite").read()
            if hashlib.sha256(data).hexdigest() != info["sha256"]:
                lines.append(f"Skipped backup {b['id']}: database copy failed its checksum")
                continue
            target = Path(db["path"])
            label = utcnow().strftime("%Y%m%dT%H%M%SZ")
            if target.exists():
                kept = self._quarantine(target, label)
                lines.append(f"Kept the damaged database as evidence: {kept}")
            for suffix in ("-wal", "-shm", "-journal"):
                Path(str(target) + suffix).unlink(missing_ok=True)
            tmp = target.with_name(f".{target.name}.restoring")
            tmp.write_bytes(data)
            os.replace(tmp, target)
            after = self.database_state(db)
            ok = after["status"] == "ok" and after.get("tables") == info["tables"]
            lines.append(f"Restored {name} from backup {b['id']} "
                         f"({'separate storage' if location == 'offsite' else 'backup folder'}).")
            lines.append(f"After restore: integrity {'ok' if after['status'] == 'ok' else after.get('reason')}, "
                         f"{after.get('tables', 0)} tables (expected {info['tables']}).")
            return Outcome(0 if ok else 1, "\n".join(lines), verified=ok,
                           verification=("Database opens, passes its integrity check and has all its tables"
                                         if ok else "The restored database failed its checks"),
                           details={"backup_id": b["id"], "rows": info.get("rows")})
        lines.append(f"NOT RECOVERED: no verified clean backup older than the incident holds database {name}, "
                     "so it cannot be restored from backups.")
        return Outcome(1, "\n".join(lines), verified=False, verification="No valid database backup")

    # Ransomware response -----------------------------------------------------------------

    def quarantine_suspicious(self) -> Outcome:
        found = self.ransomware_indicators()
        moved = []
        if self.dry_run:
            return Outcome(0, "DRY RUN: would quarantine encrypted files and ransom notes.", dry_run=True)
        label = "ransomware-" + utcnow().strftime("%Y%m%dT%H%M%SZ")
        for path in found["renamed"] + found["notes"]:
            p = Path(path)
            if p.exists() and self.is_protected(p):
                moved.append(str(self._quarantine(p, label)))
        after = self.ransomware_indicators()
        left = after["renamed"] + after["notes"]
        text = (f"Moved {len(moved)} encrypted files and ransom notes out of the protected folders into "
                f"{self.state / 'quarantine' / label}." if moved else "No encrypted files or ransom notes were found.")
        return Outcome(0 if not left else 1, text, verified=not left,
                       verification="No encrypted files or ransom notes remain in protected folders"
                       if not left else f"{len(left)} suspicious files remain",
                       details={"quarantined": moved})

    def preserve_evidence(self, extra: dict | None = None, log_paths: list[str] | None = None) -> Outcome:
        if self.dry_run:
            return Outcome(0, "DRY RUN: would preserve evidence.", dry_run=True)
        stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
        out = self.state / "evidence" / f"evidence-{stamp}.tar.gz"
        indicators = self.ransomware_indicators()
        samples = (indicators["notes"] + indicators["renamed"])[:20]
        snapshot = {"collected_at": iso(utcnow()), "ransomware_indicators": indicators,
                    "file_states": [s for s in self.file_states() if s["status"] != "ok"], **(extra or {})}
        count = 0
        with tarfile.open(out, "w:gz") as tar:
            raw = json.dumps(snapshot, indent=1, default=str).encode()
            info = tarfile.TarInfo("snapshot.json")
            info.size = len(raw)
            info.mtime = int(time.time())
            tar.addfile(info, io.BytesIO(raw))
            for path in samples + [p for p in (log_paths or []) if os.path.isfile(p) and os.access(p, os.R_OK)]:
                if Path(path).exists():
                    tar.add(path, arcname="files/" + path.lstrip("/"), recursive=False)
                    count += 1
        digest = sha256_file(out)
        Path(f"{out}.sha256").write_text(f"{digest}  {out.name}\n")
        os.chmod(out, 0o400)
        os.chmod(f"{out}.sha256", 0o400)
        ok = sha256_file(out) == digest
        return Outcome(0, f"Evidence preserved at {out} with {count} files and a system snapshot, SHA-256 {digest}",
                       verified=ok, verification="Evidence archive written, read-only, checksum recorded",
                       details={"path": str(out), "sha256": digest})

    # Storage -----------------------------------------------------------------------------

    def clear_cache(self) -> Outcome:
        if not self.cache_dirs:
            return Outcome(78, "No cache folders are configured for this node.", verified=False,
                           verification="Nothing to clear")
        if self.dry_run:
            return Outcome(0, "DRY RUN: would clear " + ", ".join(self.cache_dirs), dry_run=True)
        lines, freed = [], 0
        for d in self.cache_dirs:
            if d.rstrip("/") in PROTECTED_SYSTEM or self.is_protected(d):
                lines.append(f"Refused to clear protected path {d}")
                continue
            path = Path(d)
            if not path.is_dir() or path.is_symlink():
                continue
            for child in path.iterdir():
                try:
                    size = sum(f.stat().st_size for f in child.rglob("*") if f.is_file()) if child.is_dir() else child.stat().st_size
                    shutil.rmtree(child) if child.is_dir() and not child.is_symlink() else child.unlink()
                    freed += size
                except OSError as exc:
                    lines.append(f"Could not remove {child}: {exc}")
            lines.append(f"Cleared cache folder {d}")
        mb = freed / 1048576
        return Outcome(0, f"Freed {mb:.1f} MB.\n" + "\n".join(lines), verified=True,
                       verification=f"Cache folders emptied, {mb:.1f} MB freed", details={"freed_mb": round(mb, 1)})

    def status(self) -> dict:
        items = self.catalog()
        clean = [b for b in items if b["clean"]]
        return {"backups": len(items), "latest": items[-1]["created_at"] if items else None,
                "latest_clean": clean[-1]["created_at"] if clean else None,
                "offsite": bool(self.offsite), "protected": [e["path"] for e in self.protected]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", required=True)
    parser.add_argument("command", choices=["backup", "verify", "status", "baseline"])
    args = parser.parse_args()
    guard = DataGuard(json.loads(Path(args.config).read_text()))
    guard.ensure_baseline()
    if args.command == "status":
        print(json.dumps(guard.status(), indent=2))
        return 0
    outcome = {"backup": lambda: guard.create_backup("scheduled by cron"), "verify": guard.verify_backups,
               "baseline": guard.accept_baseline}[args.command]()
    print(outcome.output)
    return outcome.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
