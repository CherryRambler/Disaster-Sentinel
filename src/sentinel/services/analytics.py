"""Identification and analytics worker (slide 12, step 2).

Reads new telemetry from the repository, runs detection and correlation, and writes
detections and incidents back. Only one replica does work at a time, through a
Postgres advisory lock, so extra replicas act as hot standbys (slide 4: high availability).
"""
from __future__ import annotations

import logging
import os
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone

import sqlalchemy as sa

from ..compliance import audit
from ..config import Policy, policy
from ..correlation.engine import Decision, Hazard, Node, Signal, evaluate
from ..correlation.risk import RANK, assess
from ..db import (detections, get_engine, hazard_events, incidents, ingest_batches, kv, log_events, metrics, nodes,
                  recovery_actions, resource_events, resources)
from ..detection.ml_anomaly import MLAnomalyDetector
from ..detection.signatures import SignatureMatcher
from ..detection.zscore import ZScoreDetector

log = logging.getLogger("sentinel.analytics")
LOCK_ID = 7215001
BATCH = 5000
SEVERITY_ORDER = RANK
# These need a person to close them. Faults that clear by themselves can auto-resolve.
HUMAN_CLOSE = {"cyber_breach", "brute_force", "system_critical", "hazard_infrastructure", "ransomware",
               "suspicious_process"}
BAD = {"missing", "corrupted", "down", "degraded", "suspicious", "alert"}
# How a resource status becomes a signal for the correlation engine.
RESOURCE_SIGNAL = {
    ("file", "missing"): "file_missing", ("file", "corrupted"): "file_corrupted",
    ("security", "alert"): "ransomware", ("process", "suspicious"): "suspicious_process",
    ("service", "down"): "service_down", ("url", "down"): "url_down",
    ("database", "missing"): "db_down", ("database", "corrupted"): "db_down", ("database", "down"): "db_down",
    ("network", "down"): "network_down", ("storage", "degraded"): "storage_quota",
}


class Analytics:
    def __init__(self, engine: sa.Engine, pol: Policy | None = None):
        self.engine = engine
        self.policy = pol or policy()
        self.detector = ZScoreDetector(self.policy.detection)
        self.ml = MLAnomalyDetector(self.policy.anomaly_ml, self.policy.detection.window)
        self.matcher = SignatureMatcher(self.policy.signatures, self.policy.self_log_tags)
        self._seeded: set[str] = set()
        self._silent_flagged: dict[str, datetime] = {}
        self.started_at = datetime.now(timezone.utc)

    def _seed(self, conn: sa.Connection, node_id: str) -> None:
        if node_id in self._seeded:
            return
        self._seeded.add(node_id)
        rows = conn.execute(
            sa.select(metrics.c.cpu, metrics.c.mem, metrics.c.disk, metrics.c.load1, metrics.c.procs)
            .where(metrics.c.node_id == node_id, metrics.c.processed)
            .order_by(metrics.c.ts.desc()).limit(self.policy.detection.window)
        ).mappings().all()
        for name in ("cpu", "mem", "disk"):
            values = [r[name] for r in reversed(rows) if r[name] is not None]
            self.detector.seed(node_id, name, values)
        self.ml.seed(node_id, [dict(r) for r in reversed(rows)])

    def _detect_metrics(self, conn: sa.Connection) -> set[str]:
        rows = conn.execute(
            sa.select(metrics).where(~metrics.c.processed).order_by(metrics.c.ts).limit(BATCH)
        ).mappings().all()
        touched: set[str] = set()
        out = []
        tops = {}
        if rows:
            for n in conn.execute(sa.select(nodes.c.id, nodes.c.agent)):
                top = ((n.agent or {}).get("top_processes") or [None])[0]
                if top and top.get("cpu", 0) >= 20:
                    tops[n.id] = top
        for row in rows:
            self._seed(conn, row["node_id"])
            touched.add(row["node_id"])
            top = tops.get(row["node_id"])
            extra = {"top_pid": str(top["pid"]), "top_process": top["name"]} if top else {}
            for name in ("cpu", "mem", "disk"):
                found = self.detector.observe(row["node_id"], name, row["ts"], row[name])
                if found:
                    out.append(dict(
                        ts=found.ts, node_id=found.node_id, modality="metric", name=name, strength="weak",
                        attrs={"value": found.value, "z": found.z, "mean": found.mean, "std": found.std,
                               "reason": found.reason, "duration_s": found.duration_s,
                               **(extra if name == "cpu" else {})},
                    ))
            unusual = self.ml.observe(row["node_id"], row["ts"], dict(row))
            if unusual:
                out.append(dict(
                    ts=unusual.ts, node_id=unusual.node_id, modality="metric", name="ml_anomaly", strength="weak",
                    attrs={"score": unusual.score, "feature": unusual.feature, "value": unusual.value,
                           "usual": unusual.usual, "explanation": unusual.explanation},
                ))
        if rows:
            conn.execute(metrics.update().where(metrics.c.id.in_([r["id"] for r in rows])).values(processed=True))
        if out:
            conn.execute(detections.insert(), out)
        return touched

    def _detect_logs(self, conn: sa.Connection) -> set[str]:
        rows = conn.execute(
            sa.select(log_events).where(~log_events.c.processed).order_by(log_events.c.id).limit(BATCH)
        ).mappings().all()
        touched: set[str] = set()
        out = []
        for row in rows:
            touched.add(row["node_id"])
            for match in self.matcher.match(row["line"]):
                out.append(dict(
                    ts=row["ts"], node_id=row["node_id"], modality="log", name=match.class_,
                    strength=match.strength,
                    attrs={**match.attrs, "signature": match.name, "source": row["source"], "log_id": row["id"]},
                ))
        if rows:
            conn.execute(log_events.update().where(log_events.c.id.in_([r["id"] for r in rows])).values(processed=True))
        if out:
            conn.execute(detections.insert(), out)
        return touched

    def _detect_resources(self, conn: sa.Connection) -> set[str]:
        rows = conn.execute(
            sa.select(resource_events).where(~resource_events.c.processed).order_by(resource_events.c.id).limit(BATCH)
        ).mappings().all()
        touched: set[str] = set()
        out = []
        for row in rows:
            touched.add(row["node_id"])
            name = RESOURCE_SIGNAL.get((row["kind"], row["status"]))
            if not name:
                continue
            out.append(dict(
                ts=row["ts"], node_id=row["node_id"], modality="resource", name=name, strength="hard",
                attrs={**(row["detail"] or {}), "kind": row["kind"], "resource": row["name"],
                       "target": row["target"], "critical": row["critical"], "status": row["status"]},
            ))
        if rows:
            conn.execute(resource_events.update().where(resource_events.c.id.in_([r["id"] for r in rows]))
                         .values(processed=True))
        if out:
            conn.execute(detections.insert(), out)
        return touched

    def _silent(self, last_seen: datetime | None, now: datetime) -> bool:
        """Silence only counts from when this worker started, so a restart of the whole system
        does not report every node as down before its agent has had a chance to reconnect."""
        if last_seen is None:
            return False
        since = max(last_seen, self.started_at)
        return now - since > timedelta(seconds=self.policy.correlation.heartbeat_silent_s)

    def _detect_silence(self, conn: sa.Connection, now: datetime) -> set[str]:
        touched = set()
        for row in conn.execute(sa.select(nodes.c.id, nodes.c.last_seen).where(nodes.c.last_seen.is_not(None))):
            if self._silent(row.last_seen, now):
                touched.add(row.id)
                flagged = self._silent_flagged.get(row.id)
                if flagged is None or now - flagged > timedelta(seconds=self.policy.correlation.window_s / 2):
                    self._silent_flagged[row.id] = now
                    conn.execute(detections.insert().values(
                        ts=now, node_id=row.id, modality="heartbeat", name="silent", strength="weak",
                        attrs={"last_seen": row.last_seen.isoformat()},
                    ))
            else:
                self._silent_flagged.pop(row.id, None)
        return touched

    def _hazards(self, conn: sa.Connection, now: datetime) -> list[Hazard]:
        rows = conn.execute(sa.select(hazard_events).where(
            hazard_events.c.expires_at >= now, hazard_events.c.starts_at <= now
        )).mappings().all()
        return [Hazard(
            id=r["id"], source=r["source"], hazard_type=r["hazard_type"], severity=r["severity"],
            title=r["title"], lat=r["lat"], lon=r["lon"], radius_km=r["radius_km"],
            verified=r["verified"], starts_at=r["starts_at"], expires_at=r["expires_at"],
        ) for r in rows]

    def _apply(self, conn: sa.Connection, node_id: str, d: Decision, now: datetime,
               hazards: list[Hazard] | None = None) -> None:
        pb = self.policy.playbooks.get(d.category)
        linked = [h for h in hazards or [] if h.id in d.hazard_ids]
        worst = max((h.severity for h in linked), key=lambda s: ["unknown", "minor", "moderate", "severe", "extreme"].index(s)
                    if s in ["unknown", "minor", "moderate", "severe", "extreme"] else 0, default=None)
        a = assess(d.category, d.severity == "HIGH", d.attrs, self.policy, hazard_severity=worst,
                   official_hazard_nearby=any(h.verified for h in linked))
        reportable = pb is not None and pb.certin_type and RANK[a.severity] >= RANK["HIGH"]
        existing = conn.execute(sa.select(incidents).where(
            incidents.c.node_id == node_id, incidents.c.category == d.category,
            incidents.c.status == "open",
        ).with_for_update()).mappings().first()

        if existing is None:
            certin = pb.certin_type if reportable else None
            hours = self.policy.compliance.report_deadline_hours
            row = conn.execute(incidents.insert().values(
                node_id=node_id, category=d.category, severity=a.severity, family=a.family,
                risk_score=a.risk, risk_factors=a.factors, status="open",
                title=d.title, summary=d.summary, reasons=d.reasons, attrs=d.attrs,
                hazard_ids=d.hazard_ids, noticed_at=now, last_signal_at=now,
                certin_type=certin,
                certin_deadline=now + timedelta(hours=hours) if certin else None,
            ).returning(incidents.c.id)).one()
            audit.append(conn, "incident_opened", {
                "incident": row.id, "node": node_id, "category": d.category, "severity": a.severity,
                "family": a.family, "risk": a.risk, "reasons": d.reasons, "certin_type": certin,
            }, now)
            return

        merged = {**existing["attrs"], **d.attrs}
        for key in ("resources", "files", "missing", "corrupted"):
            if key in existing["attrs"] or key in d.attrs:
                merged[key] = sorted(set(existing["attrs"].get(key) or []) | set(d.attrs.get(key) or []))[:200]
        values: dict = {"last_signal_at": now, "reasons": d.reasons, "summary": d.summary,
                        "title": d.title, "attrs": merged,
                        "hazard_ids": d.hazard_ids or existing["hazard_ids"]}
        if RANK[a.severity] > RANK.get(existing["severity"], 0) or a.risk > (existing["risk_score"] or 0):
            values.update(risk_score=max(a.risk, existing["risk_score"] or 0), risk_factors=a.factors,
                          family=a.family)
        if RANK[a.severity] > RANK.get(existing["severity"], 0):
            certin = pb.certin_type if reportable else existing["certin_type"]
            hours = self.policy.compliance.report_deadline_hours
            values.update(severity=a.severity, certin_type=certin)
            if certin and not existing["certin_deadline"]:
                values["certin_deadline"] = now + timedelta(hours=hours)
            audit.append(conn, "incident_escalated", {
                "incident": existing["id"], "from": existing["severity"], "to": a.severity,
                "reasons": d.reasons,
            }, now)
        conn.execute(incidents.update().where(incidents.c.id == existing["id"]).values(**values))

    def _busy(self, conn: sa.Connection, incident_id: int) -> bool:
        return conn.execute(sa.select(recovery_actions.c.id).where(
            recovery_actions.c.incident_id == incident_id,
            recovery_actions.c.status.in_(("pending", "claimed", "awaiting_approval")),
        )).first() is not None

    def _resolve(self, conn: sa.Connection, row, now: datetime, outcome: str) -> None:
        # The recovery engine's own verdict on its steps takes precedence over this note.
        conn.execute(incidents.update().where(incidents.c.id == row["id"]).values(
            status="resolved", resolved_at=now, resolved_by="auto",
            recovery_outcome=sa.func.coalesce(incidents.c.recovery_outcome, outcome),
        ))
        audit.append(conn, "incident_auto_resolved", {"incident": row["id"], "node": row["node_id"],
                                                      "outcome": outcome}, now)

    def _auto_resolve(self, conn: sa.Connection, now: datetime) -> None:
        open_rows = conn.execute(sa.select(incidents).where(incidents.c.status == "open")).mappings().all()
        last_seen = dict(conn.execute(sa.select(nodes.c.id, nodes.c.last_seen)).all())
        health = {(r.node_id, f"{r.kind}:{r.name}"): r.status for r in conn.execute(
            sa.select(resources.c.node_id, resources.c.kind, resources.c.name, resources.c.status))}
        quiet = now - timedelta(seconds=self.policy.correlation.auto_resolve_s)
        for row in open_rows:
            keys = row["attrs"].get("resources") or []
            if row["category"] == "node_unreachable":
                if not self._silent(last_seen.get(row["node_id"]), now):
                    self._resolve(conn, row, now, "The node is reporting again and has sent the telemetry it kept while cut off.")
                continue
            if keys:
                # Resource incidents end when every affected resource checks healthy again.
                healthy = all(health.get((row["node_id"], k)) == "ok" for k in keys)
                if not healthy or self._busy(conn, row["id"]):
                    continue
                if row["category"] in HUMAN_CLOSE:
                    continue  # Recovered, but an attack still needs a person to close it.
                self._resolve(conn, row, now, "Every affected resource passed its health check again.")
                continue
            if row["last_signal_at"] >= quiet:
                continue
            if row["category"] in HUMAN_CLOSE and RANK.get(row["severity"], 0) >= RANK["HIGH"]:
                continue
            if self._busy(conn, row["id"]):
                continue
            self._resolve(conn, row, now, "No new signals for a while, so the problem has cleared.")

    def tick(self, now: datetime | None = None) -> int:
        now = now or datetime.now(timezone.utc)
        with self.engine.begin() as conn:
            touched = (self._detect_metrics(conn) | self._detect_logs(conn) | self._detect_resources(conn)
                       | self._detect_silence(conn, now))
            hazards = self._hazards(conn, now)
            all_nodes = {r["id"]: r for r in conn.execute(sa.select(nodes)).mappings()}
            # A hazard can make any located node relevant even when its telemetry is quiet.
            targets = set(all_nodes) if hazards else touched
            health = {(r.node_id, r.kind, r.name): r.status for r in conn.execute(
                sa.select(resources.c.node_id, resources.c.kind, resources.c.name, resources.c.status))}

            window_start = now - timedelta(seconds=self.policy.correlation.window_s)
            signals_by_node: dict[str, list[Signal]] = defaultdict(list)
            for row in conn.execute(sa.select(detections).where(detections.c.ts >= window_start)).mappings():
                node_id = row["node_id"]
                # Facts about resources and silence only count while they are still true, so a
                # problem that was just fixed does not open a new incident.
                if row["modality"] == "resource":
                    a = row["attrs"]
                    if health.get((node_id, a.get("kind"), a.get("resource"))) not in BAD:
                        continue
                if row["modality"] == "heartbeat":
                    record = all_nodes.get(node_id)
                    if not record or not self._silent(record["last_seen"], now):
                        continue
                signals_by_node[node_id].append(Signal(
                    ts=row["ts"], modality=row["modality"], name=row["name"],
                    strength=row["strength"], attrs=row["attrs"],
                ))
                targets.add(node_id)

            made = 0
            for node_id in targets:
                record = all_nodes.get(node_id)
                node = Node(node_id, record["lat"] if record else None, record["lon"] if record else None)
                for decision in evaluate(node, signals_by_node.get(node_id, []), hazards, now, self.policy.correlation):
                    self._apply(conn, node_id, decision, now, hazards)
                    made += 1
            self._auto_resolve(conn, now)
        return made

    def housekeeping(self, now: datetime | None = None) -> None:
        now = now or datetime.now(timezone.utc)
        horizon = now - timedelta(days=self.policy.compliance.retention_days)
        with self.engine.begin() as conn:
            removed = 0
            for table in (metrics, log_events):
                removed += conn.execute(table.delete().where(table.c.ts < horizon)).rowcount or 0
            conn.execute(detections.delete().where(detections.c.ts < horizon))
            conn.execute(resource_events.delete().where(resource_events.c.ts < horizon))
            conn.execute(ingest_batches.delete().where(ingest_batches.c.received_at < horizon))
            if removed:
                audit.append(conn, "retention_purge", {"rows": removed, "older_than": horizon.isoformat()}, now)
            anchor_path = os.environ.get("AUDIT_ANCHOR_PATH")
            if anchor_path:
                audit.write_anchor(conn, anchor_path)


def record_profile(engine: sa.Engine, pol: Policy) -> None:
    """Audit each change of the policy profile, so behaviour changes leave a trace."""
    with engine.begin() as conn:
        current = conn.execute(sa.select(kv.c.value).where(kv.c.key == "policy")).scalar()
        if not current or current.get("digest") != pol.digest:
            value = {"digest": pol.digest, "version": pol.profile_version}
            audit.append(conn, "policy_loaded", value)
            statement = sa.dialects.postgresql.insert(kv).values(key="policy", value=value)
            conn.execute(statement.on_conflict_do_update(index_elements=["key"], set_={"value": value}))


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    engine, pol = get_engine(), policy()
    worker = Analytics(engine, pol)
    interval = float(os.environ.get("ANALYTICS_INTERVAL_S", "5"))
    lock = engine.connect()
    while not lock.execute(sa.text("SELECT pg_try_advisory_lock(:i)"), {"i": LOCK_ID}).scalar():
        lock.rollback()
        log.info("Another analytics replica is active. Standing by.")
        time.sleep(10)
    lock.commit()
    log.info("Analytics active with profile %s", pol.profile_version)
    record_profile(engine, pol)
    last_housekeeping = 0.0
    while True:
        try:
            worker.tick()
            if time.time() - last_housekeeping > pol.compliance.anchor_every_s:
                worker.housekeeping()
                last_housekeeping = time.time()
        except Exception:
            log.exception("Analytics tick failed, retrying")
        time.sleep(interval)


if __name__ == "__main__":
    main()
