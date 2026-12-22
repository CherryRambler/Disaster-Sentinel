"""Telemetry ingestion API for edge agents (slide 10, technique 3; slide 13, model 4).

Agents authenticate with a per-node bearer token and only ever connect outbound.
Batches carry an ID so a retry after a network failure cannot create duplicates.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal

import sqlalchemy as sa
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from ..compliance import audit
from ..config import policy
from sqlalchemy.dialects.postgresql import insert as pg_insert

from ..db import (backups, get_engine, ingest_batches, log_events, metrics, nodes, recovery_actions,
                  resource_events, resources, simulations)

log = logging.getLogger("sentinel.ingest")
app = FastAPI(title="Disaster Sentinel ingest", docs_url=None, redoc_url=None, openapi_url=None)

MAX_BODY = 4 * 1024 * 1024
MAX_FUTURE = timedelta(minutes=5)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class MetricSample(BaseModel):
    ts: datetime
    cpu: float | None = Field(default=None, ge=0, le=100)
    mem: float | None = Field(default=None, ge=0, le=100)
    disk: float | None = Field(default=None, ge=0, le=100)
    load1: float | None = Field(default=None, ge=0)
    procs: int | None = Field(default=None, ge=0)
    net_ms: float | None = Field(default=None, ge=0)


class LogLine(BaseModel):
    ts: datetime
    source: str = Field(max_length=120)
    line: str = Field(max_length=8192)

    @field_validator("line", "source")
    @classmethod
    def no_nul(cls, value: str) -> str:
        return value.replace("\x00", "")  # PostgreSQL text cannot hold NUL bytes


STATUSES = Literal["ok", "missing", "corrupted", "down", "degraded", "suspicious", "alert", "unknown"]


class ResourceIn(BaseModel):
    kind: str = Field(max_length=16, pattern=r"^[a-z_]+$")
    name: str = Field(max_length=255)
    status: STATUSES
    target: str | None = Field(default=None, max_length=2000)
    critical: bool = False
    detail: dict = Field(default_factory=dict)
    checked_at: datetime


class BackupIn(BaseModel):
    backup_id: str = Field(max_length=64)
    location: Literal["primary", "offsite"]
    path: str = Field(max_length=2000)
    created_at: datetime
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size_bytes: int = Field(ge=0)
    files: int = Field(ge=0)
    databases: list[str] = Field(default_factory=list, max_length=50)
    reason: str | None = Field(default=None, max_length=120)
    clean: bool
    clean_note: str | None = Field(default=None, max_length=2000)
    verified_at: datetime | None = None
    verify_ok: bool | None = None
    present: bool = True


class AgentStatus(BaseModel):
    version: str = Field(default="", max_length=32)
    hostname: str = Field(default="", max_length=255)
    mode: str = Field(default="dry_run", max_length=16)
    recovery_ready: bool = False
    ntp_synced: bool | None = None
    spooled: int = 0
    dropped: int = 0
    sources: list[str] = Field(default_factory=list, max_length=20)
    self_cpu: float | None = None
    self_rss_mb: float | None = None
    data_mode: str | None = Field(default=None, max_length=16)
    top_processes: list[dict] = Field(default_factory=list, max_length=20)
    process_count: int | None = None
    sandbox: dict | None = None
    simulations: bool = False
    backup_every_s: float | None = None
    next_backup: str | None = Field(default=None, max_length=64)
    protected: list[str] = Field(default_factory=list, max_length=50)
    offsite: str | None = Field(default=None, max_length=2000)


class Batch(BaseModel):
    batch_id: uuid.UUID
    sent_at: datetime
    status: AgentStatus = Field(default_factory=AgentStatus)
    metrics: list[MetricSample] = Field(default_factory=list, max_length=20000)
    logs: list[LogLine] = Field(default_factory=list, max_length=20000)
    resources: list[ResourceIn] = Field(default_factory=list, max_length=2000)
    backups: list[BackupIn] | None = Field(default=None, max_length=500)

    @field_validator("sent_at")
    @classmethod
    def aware(cls, value: datetime) -> datetime:
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


class ActionResult(BaseModel):
    exit_code: int
    dry_run: bool
    output: str = Field(default="", max_length=20000)
    verified: bool | None = None
    verification: str = Field(default="", max_length=2000)
    details: dict = Field(default_factory=dict)


class SimulationResult(BaseModel):
    ok: bool
    output: str = Field(default="", max_length=5000)


def current_node(authorization: Annotated[str | None, Header()] = None) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing bearer token")
    token_hash = hash_token(authorization.removeprefix("Bearer ").strip())
    with get_engine().connect() as conn:
        row = conn.execute(sa.select(nodes.c.id, nodes.c.token_hash).where(nodes.c.token_hash == token_hash)).first()
    if row is None or not hmac.compare_digest(row.token_hash, token_hash):
        raise HTTPException(401, "Unknown node token")
    return {"id": row.id}


def _clean_ts(ts: datetime, now: datetime) -> datetime:
    """A wrong agent clock must not write the future into the time series."""
    ts = ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    return now if ts > now + MAX_FUTURE else ts


@app.middleware("http")
async def limit_body(request: Request, call_next):
    length = request.headers.get("content-length")
    if length and int(length) > MAX_BODY:
        from fastapi.responses import JSONResponse

        return JSONResponse({"detail": "Batch too large"}, status_code=413)
    return await call_next(request)


@app.get("/healthz")
def healthz() -> dict:
    with get_engine().connect() as conn:
        conn.execute(sa.text("SELECT 1"))
    return {"ok": True}


@app.post("/v1/telemetry")
def telemetry(batch: Batch, node: Annotated[dict, Depends(current_node)]) -> dict:
    now = datetime.now(timezone.utc)
    batch_id = str(batch.batch_id)
    skew = (now - batch.sent_at).total_seconds()
    with get_engine().begin() as conn:
        duplicate = conn.execute(
            sa.select(ingest_batches.c.batch_id).where(ingest_batches.c.batch_id == batch_id)
        ).first()
        if duplicate:
            return {"accepted": False, "duplicate": True, "server_time": now.isoformat()}
        conn.execute(ingest_batches.insert().inline().values(batch_id=batch_id, node_id=node["id"]))
        if batch.metrics:
            conn.execute(metrics.insert().inline(), [
                dict(ts=_clean_ts(m.ts, now), node_id=node["id"], cpu=m.cpu, mem=m.mem, disk=m.disk, load1=m.load1,
                     procs=m.procs, net_ms=m.net_ms)
                for m in batch.metrics
            ])
        if batch.logs:
            rows = [
                dict(ts=_clean_ts(l.ts, now), node_id=node["id"], batch_id=batch_id, seq=i,
                     source=l.source, line=l.line)
                for i, l in enumerate(batch.logs)
            ]
            conn.execute(log_events.insert().inline(), rows)
            audit.append(conn, "log_batch", {
                "batch_id": batch_id, "node": node["id"], "count": len(rows),
                "sha256": audit.batch_digest([(r["seq"], r["source"], r["line"]) for r in rows]),
            }, now)
        if batch.resources:
            store_resources(conn, node["id"], batch.resources, now)
        if batch.backups is not None:
            store_backups(conn, node["id"], batch.backups, now)
        conn.execute(nodes.update().where(nodes.c.id == node["id"]).values(
            last_seen=now, clock_skew_s=round(skew, 3), hostname=batch.status.hostname or None,
            agent=batch.status.model_dump(),
        ))
    return {"accepted": True, "server_time": now.isoformat(),
            "clock_skew_ok": abs(skew) <= policy().compliance.max_clock_skew_s}


def store_resources(conn: sa.Connection, node_id: str, items: list[ResourceIn], now: datetime) -> int:
    """Keep the latest status of each resource, and a history row whenever a status changes."""
    current = {
        (r.kind, r.name): r for r in conn.execute(
            sa.select(resources.c.kind, resources.c.name, resources.c.status).where(resources.c.node_id == node_id)
        )
    }
    changed = 0
    for item in items:
        ts = _clean_ts(item.checked_at, now)
        detail = {k: v for k, v in item.detail.items()}
        old = current.get((item.kind, item.name))
        if old is None:
            conn.execute(resources.insert().inline().values(
                node_id=node_id, kind=item.kind, name=item.name, target=item.target, status=item.status,
                detail=detail, critical=item.critical, checked_at=ts, changed_at=ts,
            ))
        elif old.status != item.status:
            conn.execute(resources.update().where(
                resources.c.node_id == node_id, resources.c.kind == item.kind, resources.c.name == item.name,
            ).values(target=item.target, status=item.status, detail=detail, critical=item.critical,
                     checked_at=ts, changed_at=ts))
        else:
            conn.execute(resources.update().where(
                resources.c.node_id == node_id, resources.c.kind == item.kind, resources.c.name == item.name,
            ).values(target=item.target, detail=detail, critical=item.critical, checked_at=ts))
        if old is None or old.status != item.status:
            current[(item.kind, item.name)] = item
            conn.execute(resource_events.insert().inline().values(
                ts=ts, node_id=node_id, kind=item.kind, name=item.name, target=item.target, status=item.status,
                previous=old.status if old else None, detail=detail, critical=item.critical,
                # A first sighting that is healthy needs no analysis.
                processed=old is None and item.status == "ok",
            ))
            changed += 1
    return changed


def store_backups(conn: sa.Connection, node_id: str, items: list[BackupIn], now: datetime) -> None:
    reported = set()
    for b in items:
        reported.add((b.backup_id, b.location))
        values = dict(node_id=node_id, backup_id=b.backup_id, location=b.location, path=b.path,
                      created_at=b.created_at, sha256=b.sha256, size_bytes=b.size_bytes, files=b.files,
                      databases=b.databases, reason=b.reason, clean=b.clean, clean_note=b.clean_note,
                      verified_at=b.verified_at, verify_ok=b.verify_ok, present=b.present, reported_at=now)
        statement = pg_insert(backups).values(**values)
        conn.execute(statement.on_conflict_do_update(
            constraint="uq_backup", set_={k: v for k, v in values.items() if k not in {"node_id", "backup_id", "location"}},
        ))
    # Copies the agent no longer lists were rotated away.
    for row in conn.execute(sa.select(backups.c.id, backups.c.backup_id, backups.c.location).where(
            backups.c.node_id == node_id, backups.c.present)):
        if (row.backup_id, row.location) not in reported:
            conn.execute(backups.update().where(backups.c.id == row.id).values(present=False, reported_at=now))


@app.post("/v1/actions/claim")
def claim(node: Annotated[dict, Depends(current_node)]) -> dict:
    """Hand the node its pending actions. Row locks stop an action being claimed twice."""
    now = datetime.now(timezone.utc)
    with get_engine().begin() as conn:
        sims = conn.execute(sa.select(simulations).where(
            simulations.c.node_id == node["id"], simulations.c.status == "pending",
        ).order_by(simulations.c.id).limit(5).with_for_update(skip_locked=True)).mappings().all()
        sim_out = []
        for row in sims:
            conn.execute(simulations.update().where(simulations.c.id == row["id"]).values(
                status="claimed", claimed_at=now))
            sim_out.append({"id": row["id"], "scenario": row["scenario"]})
        rows = conn.execute(sa.select(recovery_actions).where(
            recovery_actions.c.node_id == node["id"], recovery_actions.c.status == "pending",
            recovery_actions.c.expires_at >= now,
        ).order_by(recovery_actions.c.id).limit(10).with_for_update(skip_locked=True)).mappings().all()
        out = []
        for row in rows:
            conn.execute(recovery_actions.update().where(recovery_actions.c.id == row["id"]).values(
                status="claimed", claimed_at=now,
            ))
            audit.append(conn, "recovery_claimed", {"action_id": row["id"], "node": node["id"]}, now)
            out.append({"id": row["id"], "action": row["action"], "arg": row["arg"], "params": row["params"] or {}})
    return {"actions": out, "simulations": sim_out}


@app.post("/v1/simulations/{sim_id}/result")
def simulation_result(sim_id: int, body: SimulationResult, node: Annotated[dict, Depends(current_node)]) -> dict:
    now = datetime.now(timezone.utc)
    with get_engine().begin() as conn:
        done = conn.execute(simulations.update().where(
            simulations.c.id == sim_id, simulations.c.node_id == node["id"], simulations.c.status == "claimed",
        ).values(status="done" if body.ok else "failed", finished_at=now, output=body.output)).rowcount
        if not done:
            raise HTTPException(404, "No such simulation waiting for this node")
        audit.append(conn, "simulation_finished", {"simulation": sim_id, "node": node["id"], "ok": body.ok}, now)
    return {"accepted": True}


@app.post("/v1/actions/{action_id}/result")
def result(action_id: int, body: ActionResult, node: Annotated[dict, Depends(current_node)]) -> dict:
    now = datetime.now(timezone.utc)
    with get_engine().begin() as conn:
        row = conn.execute(sa.select(recovery_actions).where(
            recovery_actions.c.id == action_id, recovery_actions.c.node_id == node["id"],
        ).with_for_update()).mappings().first()
        if row is None:
            raise HTTPException(404, "No such action for this node")
        if row["status"] != "claimed":
            return {"accepted": False, "status": row["status"]}
        # A step only counts as done when it worked and nothing contradicted it afterwards.
        status = "done" if body.exit_code == 0 and body.verified is not False else "failed"
        output = body.output.replace("\x00", "")
        conn.execute(recovery_actions.update().where(recovery_actions.c.id == action_id).values(
            status=status, finished_at=now, exit_code=body.exit_code, dry_run=body.dry_run, output=output,
            verified=body.verified, verification=body.verification.replace("\x00", "") or None,
            details=body.details or None,
        ))
        audit.append(conn, "recovery_finished", {
            "action_id": action_id, "incident": row["incident_id"], "node": node["id"],
            "action": row["action"], "arg": row["arg"], "status": status,
            "exit_code": body.exit_code, "dry_run": body.dry_run, "verified": body.verified,
            "output_sha256": hashlib.sha256(output.encode()).hexdigest(),
        }, now)
    return {"accepted": True, "status": status}
