"""Operator dashboard and API (slide 6: the browser is the only thing users deal with).

Regex, thresholds and z-scores never reach this layer's responses as settings. People
see plain status, reasons and actions.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import logging
import os
import time
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Any

import httpx
import sqlalchemy as sa
from fastapi import Cookie, Depends, FastAPI, File, Form, Header, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from PIL import Image
from pydantic import BaseModel, Field

from ..compliance import audit
from ..agent.sandbox import scenario_list
from ..compliance.report import build_recovery_report, build_report, render_recovery_text, render_text
from ..config import env, policy
from ..correlation.engine import Hazard, Node, haversine_km, nearby_hazards
from ..correlation.risk import FAMILY_NAMES, RANK
from ..db import (audit_log, backups, crisis_reports, detections, get_engine, hazard_events, incidents, kv, metrics,
                  nodes, notifications, recovery_actions, resource_events, resources, simulations)
from ..hazards.feeds import covering_area, hazard_type_from_text
from ..ml.guidance import recommend

log = logging.getLogger("sentinel.dashboard")
STATIC = Path(__file__).resolve().parents[1] / "web" / "static"
SESSION_HOURS = 12
RELATED = [{"flood", "storm", "cyclone", "landslide"}, {"earthquake", "tsunami", "landslide"}]

app = FastAPI(title="Disaster Sentinel", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=STATIC), name="static")
_failures: dict[str, list[float]] = defaultdict(list)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


# Sessions ------------------------------------------------------------------------

def _sign(value: str) -> str:
    return hmac.new(env("SESSION_SECRET").encode(), value.encode(), hashlib.sha256).hexdigest()


def make_session(user: str, now: float | None = None) -> str:
    expires = int((time.time() if now is None else now) + SESSION_HOURS * 3600)
    body = base64.urlsafe_b64encode(json.dumps({"u": user, "e": expires}).encode()).decode()
    return f"{body}.{_sign(body)}"


def read_session(token: str | None) -> str | None:
    if not token or "." not in token:
        return None
    body, signature = token.rsplit(".", 1)
    if not hmac.compare_digest(_sign(body), signature):
        return None
    try:
        data = json.loads(base64.urlsafe_b64decode(body))
    except ValueError:
        return None
    return data["u"] if data.get("e", 0) > time.time() else None


def operator(sentinel_session: Annotated[str | None, Cookie()] = None) -> str:
    user = read_session(sentinel_session)
    if not user:
        raise HTTPException(401, "Sign in to continue")
    return user


def writer(
    user: Annotated[str, Depends(operator)],
    x_requested_with: Annotated[str | None, Header()] = None,
) -> str:
    """Browsers cannot attach this header cross-site without CORS approval, which stops CSRF."""
    if x_requested_with != "sentinel":
        raise HTTPException(403, "Missing request header")
    return user


class Login(BaseModel):
    password: str = Field(max_length=256)


@app.post("/api/login")
def login(body: Login, request: Request, response: Response) -> dict:
    client = request.client.host if request.client else "unknown"
    now = time.time()
    _failures[client] = [t for t in _failures[client] if now - t < 300]
    if len(_failures[client]) >= 5:
        raise HTTPException(429, "Too many attempts. Wait 5 minutes and try again.")
    if not hmac.compare_digest(body.password.encode(), env("OPERATOR_PASSWORD").encode()):
        _failures[client].append(now)
        raise HTTPException(401, "That password is not correct")
    _failures.pop(client, None)
    response.set_cookie(
        "sentinel_session", make_session("operator"), max_age=SESSION_HOURS * 3600, httponly=True,
        samesite="strict", secure=os.environ.get("COOKIE_SECURE", "1") == "1",
    )
    return {"ok": True}


@app.post("/api/logout")
def logout(response: Response) -> dict:
    response.delete_cookie("sentinel_session")
    return {"ok": True}


@app.get("/", response_class=HTMLResponse)
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")


@app.get("/healthz")
def healthz() -> dict:
    with get_engine().connect() as conn:
        conn.execute(sa.text("SELECT 1"))
    return {"ok": True}


# Overview ------------------------------------------------------------------------

def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _action(a: Any) -> dict:
    return {
        "id": a["id"], "incident": a["incident_id"], "node": a["node_id"], "action": a["action"],
        "target": a["arg"], "status": a["status"], "simulated": a["dry_run"],
        "output": (a["output"] or "")[-1500:], "finished_at": _iso(a["finished_at"]),
        "created_at": _iso(a["created_at"]), "verified": a["verified"], "verification": a["verification"],
        "approval_reason": a["approval_reason"], "decided_by": a["decided_by"],
    }


def _incident(row: Any, actions: list[Any], now: datetime, health: dict | None = None) -> dict:
    deadline = row["certin_deadline"]
    keys = row["attrs"].get("resources") or []
    finished = [a for a in actions if a["status"] in {"done", "failed", "rejected", "expired"}]
    return {
        "id": row["id"], "node": row["node_id"], "category": row["category"],
        "category_label": policy().category(row["category"]).label,
        "family": row["family"], "family_label": FAMILY_NAMES.get(row["family"] or "", "Unclassified"),
        "risk_score": row["risk_score"], "risk_factors": row["risk_factors"] or [],
        "severity": row["severity"], "status": row["status"], "title": row["title"],
        "summary": row["summary"], "reasons": row["reasons"],
        "noticed_at": _iso(row["noticed_at"]), "last_signal_at": _iso(row["last_signal_at"]),
        "resolved_at": _iso(row["resolved_at"]), "escalated": row["escalated_at"] is not None,
        "acknowledged_at": _iso(row["acknowledged_at"]), "acknowledged_by": row["acknowledged_by"],
        "recovered_at": _iso(row["recovered_at"]), "recovery_outcome": row["recovery_outcome"],
        "resources": [{"key": k, "kind": k.split(":", 1)[0], "name": k.split(":", 1)[1],
                       "status": (health or {}).get((row["node_id"], k), "unknown")} for k in keys],
        "progress": {"done": len(finished), "total": len(actions),
                     "ok": len([a for a in actions if a["status"] == "done"])},
        "certin": None if not row["certin_type"] else {
            "type": row["certin_type"], "deadline": _iso(deadline),
            "seconds_left": (deadline - now).total_seconds() if deadline else None,
            "reported_at": _iso(row["certin_reported_at"]), "reference": row["certin_reference"],
        },
        "actions": [_action(a) for a in actions],
    }


AUDIT_LINES = {
    "incident_opened": lambda p: ("alert" if p.get("severity") in {"HIGH", "CRITICAL"} else "log",
                                  f"Incident opened on {p.get('node')}: {p.get('category', '').replace('_', ' ')} "
                                  f"[{p.get('severity')}{', risk ' + str(p.get('risk')) if p.get('risk') is not None else ''}]"),
    "incident_escalated": lambda p: ("alert", f"Incident {p.get('incident')} raised to {p.get('to')}"),
    "incident_auto_resolved": lambda p: ("ok", f"Incident {p.get('incident')} cleared by itself on {p.get('node')}"),
    "incident_resolved": lambda p: ("ok", f"Incident {p.get('incident')} closed by operator"),
    "escalated_to_human": lambda p: ("alert", f"Response team needed for incident {p.get('incident')}: {p.get('reason')}"),
    "recovery_queued": lambda p: ("recovery", f"Recovery queued: {p.get('action')} {p.get('arg') or ''}".rstrip()
                                  + (" (waiting for approval)" if p.get("status") == "awaiting_approval" else "")),
    "incident_recovered": lambda p: ("ok", f"Incident {p.get('incident')} recovered: {p.get('outcome')}"),
    "incident_not_recovered": lambda p: ("alert", f"Incident {p.get('incident')}: {p.get('outcome')}"),
    "incident_acknowledged": lambda p: ("ok", f"Incident {p.get('incident')} acknowledged by {p.get('by')}"),
    "simulation_requested": lambda p: ("system", f"Simulation requested on {p.get('node')}: {p.get('scenario')}"),
    "simulation_finished": lambda p: ("system", f"Simulation {'ran' if p.get('ok') else 'failed'} on {p.get('node')}"),
    "admin_task": lambda p: ("recovery", f"Administrator asked {p.get('node')} to {p.get('action')}"),
    "recovery_approved": lambda p: ("ok", f"Recovery step {p.get('action_id')} approved by {p.get('by')}"),
    "recovery_rejected": lambda p: ("log", f"Recovery step {p.get('action_id')} rejected by {p.get('by')}"),
    "recovery_finished": lambda p: (
        "recovery" if p.get("status") == "done" else "alert",
        f"Recovery {p.get('status')}: {p.get('action')} {p.get('arg') or ''}".rstrip()
        + (" (simulated)" if p.get("dry_run") else " (verified)" if p.get("verified") else ""),
    ),
    "recovery_step_skipped": lambda p: ("log", f"Recovery skipped: {p.get('action')}, {p.get('reason')}"),
    "hazard_recorded": lambda p: ("log", f"Official alert recorded from {str(p.get('source')).upper()}: {p.get('type')}, {p.get('severity')}"),
    "report_filed": lambda p: ("ok", f"CERT-In report marked as filed for incident {p.get('incident')}"),
    "policy_loaded": lambda p: ("system", f"Policy profile {p.get('version')} loaded"),
}


@app.get("/api/overview")
def overview(_: Annotated[str, Depends(operator)], node: str | None = None) -> dict:
    now = datetime.now(timezone.utc)
    pol = policy()
    with get_engine().connect() as conn:
        all_nodes = conn.execute(sa.select(nodes).order_by(nodes.c.id)).mappings().all()
        node_views = []
        for n in all_nodes:
            latest = conn.execute(sa.select(metrics).where(metrics.c.node_id == n["id"])
                                  .order_by(metrics.c.ts.desc()).limit(1)).mappings().first()
            online = bool(n["last_seen"] and (now - n["last_seen"]).total_seconds() < pol.correlation.heartbeat_silent_s)
            agent = n["agent"] or {}
            node_views.append({
                "id": n["id"], "region": n["region"], "hostname": n["hostname"], "online": online,
                "last_seen": _iso(n["last_seen"]), "cpu": latest["cpu"] if latest else None,
                "mem": latest["mem"] if latest else None, "disk": latest["disk"] if latest else None,
                "net_ms": latest["net_ms"] if latest else None, "procs": latest["procs"] if latest else None,
                "top_processes": agent.get("top_processes") or [], "data_mode": agent.get("data_mode"),
                "simulations": agent.get("simulations"), "next_backup": agent.get("next_backup"),
                "backup_every_s": agent.get("backup_every_s"), "sandbox": agent.get("sandbox"),
                "metric_ts": _iso(latest["ts"]) if latest else None, "mode": agent.get("mode"),
                "recovery_ready": agent.get("recovery_ready"), "sources": agent.get("sources") or [],
                "spooled": agent.get("spooled"), "ntp_synced": agent.get("ntp_synced"),
                "clock_ok": n["clock_skew_s"] is not None and abs(n["clock_skew_s"]) <= pol.compliance.max_clock_skew_s,
                "self_cpu": agent.get("self_cpu"), "self_rss_mb": agent.get("self_rss_mb"),
                "version": agent.get("version"),
            })

        query = sa.select(incidents).where(incidents.c.status == "open").order_by(
            sa.case((incidents.c.severity == "CRITICAL", 0), (incidents.c.severity == "HIGH", 1),
                    (incidents.c.severity == "MEDIUM", 2), else_=3),
            incidents.c.risk_score.desc().nulls_last(), incidents.c.noticed_at.desc()
        )
        if node:
            query = query.where(incidents.c.node_id == node)
        open_rows = conn.execute(query).mappings().all()
        ids = [r["id"] for r in open_rows]
        by_incident: dict[int, list] = defaultdict(list)
        if ids:
            for a in conn.execute(sa.select(recovery_actions).where(recovery_actions.c.incident_id.in_(ids))
                                  .order_by(recovery_actions.c.id)).mappings():
                by_incident[a["incident_id"]].append(a)

        hazards = conn.execute(sa.select(hazard_events).where(
            hazard_events.c.expires_at >= now, hazard_events.c.starts_at <= now,
        ).order_by(hazard_events.c.first_seen.desc()).limit(300)).mappings().all()
        feed_rows = conn.execute(
            sa.select(audit_log.c.ts, audit_log.c.kind, audit_log.c.payload)
            .where(audit_log.c.kind.in_(list(AUDIT_LINES)))
            .order_by(audit_log.c.seq.desc()).limit(25)
        ).all()
        feeds_status = conn.execute(sa.select(kv.c.value).where(kv.c.key == "hazard_feeds")).scalar()
        res_rows = conn.execute(sa.select(resources.c.node_id, resources.c.kind, resources.c.name, resources.c.status)
                                .where(resources.c.node_id == node) if node else
                                sa.select(resources.c.node_id, resources.c.kind, resources.c.name, resources.c.status)).all()
        health = {(r.node_id, f"{r.kind}:{r.name}"): r.status for r in res_rows}
        unread = conn.execute(sa.select(sa.func.count()).select_from(notifications).where(
            notifications.c.channel == "dashboard", notifications.c.acknowledged_at.is_(None))).scalar()
        latest_backup = conn.execute(sa.select(backups).where(
            backups.c.present, *( [backups.c.node_id == node] if node else [])
        ).order_by(backups.c.created_at.desc()).limit(1)).mappings().first()
        recent_signals = dict(conn.execute(
            sa.select(detections.c.node_id, sa.func.count()).where(
                detections.c.ts >= now - timedelta(minutes=10),
                detections.c.modality == "log", detections.c.strength == "hard",
            ).group_by(detections.c.node_id)
        ).all())

    views = [v for v in node_views if not node or v["id"] == node]
    active = any(v["online"] for v in views)
    top = max(open_rows, key=lambda r: (RANK.get(r["severity"], 0), r["risk_score"] or 0), default=None)
    if not views or not any(v["last_seen"] for v in views):
        threat = {"level": "unknown", "label": "NO DATA YET"}
    elif top is not None and top["severity"] == "CRITICAL":
        threat = {"level": "critical", "label": "CRITICAL / ACTION UNDERWAY"}
    elif top is not None and top["severity"] == "HIGH":
        threat = {"level": "high", "label": "HIGH / ACTION UNDERWAY"}
    elif top is not None and top["severity"] == "MEDIUM":
        threat = {"level": "medium", "label": "MEDIUM / RECOVERING"}
    elif open_rows:
        threat = {"level": "guarded", "label": "GUARDED / WATCHING"}
    else:
        threat = {"level": "low", "label": "LOW / STABLE"}
    threat["risk"] = top["risk_score"] if top is not None else 0

    def count(kind: str) -> dict:
        rows = [r for r in res_rows if r.kind == kind]
        return {"ok": sum(1 for r in rows if r.status == "ok"), "total": len(rows),
                "bad": sum(1 for r in rows if r.status not in {"ok", "unknown"})}
    health_summary = {k: count(k) for k in ("service", "file", "url", "database", "network", "storage", "process")}
    health_summary["backup"] = None if latest_backup is None else {
        "created_at": _iso(latest_backup["created_at"]), "clean": latest_backup["clean"],
        "verify_ok": latest_backup["verify_ok"],
    }

    hazard_objects = [Hazard(
        id=h["id"], source=h["source"], hazard_type=h["hazard_type"], severity=h["severity"], title=h["title"],
        lat=h["lat"], lon=h["lon"], radius_km=h["radius_km"], verified=h["verified"],
        starts_at=h["starts_at"], expires_at=h["expires_at"],
    ) for h in hazards]
    near: dict[int, dict] = {}
    for n in all_nodes:
        if node and n["id"] != node:
            continue
        for h, distance in nearby_hazards(Node(n["id"], n["lat"], n["lon"]), hazard_objects, now):
            if h.id not in near or distance < near[h.id]["distance_km"]:
                near[h.id] = {
                    "id": h.id, "source": h.source, "type": h.hazard_type, "severity": h.severity, "title": h.title,
                    "verified": h.verified, "node": n["id"], "distance_km": round(distance),
                    "expires_at": _iso(h.expires_at),
                }

    feed: list[dict] = []
    for row in reversed(feed_rows):
        kind, text = AUDIT_LINES[row.kind](json.loads(row.payload))
        feed.append({"ts": _iso(row.ts), "kind": kind, "text": text})
    for v in views:
        if v["metric_ts"]:
            state = "Normal" if (v["cpu"] or 0) < 85 and (v["mem"] or 0) < 90 else "High"
            feed.append({"ts": v["metric_ts"], "kind": "telemetry",
                         "text": f"Telemetry Check on {v['id']} → CPU: {v['cpu']:.1f}%, Memory: {v['mem']:.1f}% [{state}]"})
            found = recent_signals.get(v["id"], 0)
            finding = (f"{found} critical {'entry' if found == 1 else 'entries'} in the last 10 minutes."
                       if found else "No critical anomalies.")
            if v["sources"]:
                text = f"Log Ingestion on {v['id']} → Scanned {', '.join(v['sources'])}. {finding}"
            else:
                text = f"Log Ingestion on {v['id']} → No log files are configured for this node."
            feed.append({"ts": v["metric_ts"], "kind": "log", "text": text})
            if v["recovery_ready"]:
                suffix = "simulation only" if v["mode"] != "enforce" else "live"
                feed.append({"ts": v["metric_ts"], "kind": "recovery",
                             "text": f"Recovery Script Ready: ./recovery.sh standby state ({suffix})."})
            else:
                feed.append({"ts": v["metric_ts"], "kind": "alert",
                             "text": f"Recovery script not found on {v['id']}. Automatic recovery cannot run there."})

    return {
        "now": _iso(now), "monitoring_active": active, "threat": threat, "nodes": node_views,
        "health": health_summary, "unread_notifications": unread,
        "incidents": [_incident(r, by_incident[r["id"]], now, health) for r in open_rows],
        "hazards_near": sorted(near.values(), key=lambda h: h["distance_km"]),
        "hazards_active": len(hazards), "feeds": feeds_status, "feed": feed[-40:],
    }


@app.post("/api/incidents/{incident_id}/resolve")
def resolve(incident_id: int, user: Annotated[str, Depends(writer)]) -> dict:
    now = datetime.now(timezone.utc)
    with get_engine().begin() as conn:
        done = conn.execute(incidents.update().where(
            incidents.c.id == incident_id, incidents.c.status == "open",
        ).values(status="resolved", resolved_at=now, resolved_by=user)).rowcount
        if not done:
            raise HTTPException(404, "No open incident with that number")
        # Steps nobody has run yet are cancelled with the incident.
        conn.execute(recovery_actions.update().where(
            recovery_actions.c.incident_id == incident_id,
            recovery_actions.c.status.in_(("pending", "awaiting_approval")),
        ).values(status="cancelled", finished_at=now, decided_by=user))
        audit.append(conn, "incident_resolved", {"incident": incident_id, "by": user}, now)
    return {"ok": True}


class ReportFiled(BaseModel):
    reference: str = Field(default="", max_length=120)


@app.post("/api/incidents/{incident_id}/filed")
def filed(incident_id: int, body: ReportFiled, user: Annotated[str, Depends(writer)]) -> dict:
    now = datetime.now(timezone.utc)
    with get_engine().begin() as conn:
        done = conn.execute(incidents.update().where(incidents.c.id == incident_id).values(
            certin_reported_at=now, certin_reference=body.reference or None,
        )).rowcount
        if not done:
            raise HTTPException(404, "No incident with that number")
        audit.append(conn, "report_filed", {"incident": incident_id, "by": user, "reference": body.reference}, now)
    return {"ok": True}


@app.post("/api/actions/{action_id}/{decision}")
def decide(action_id: int, decision: str, user: Annotated[str, Depends(writer)]) -> dict:
    if decision not in {"approve", "reject"}:
        raise HTTPException(404, "Unknown decision")
    status = "pending" if decision == "approve" else "rejected"
    now = datetime.now(timezone.utc)
    values: dict = {"status": status, "decided_by": user}
    if decision == "approve":
        values["expires_at"] = now + timedelta(seconds=policy().recovery.action_ttl_s)
    else:
        values["finished_at"] = now
    with get_engine().begin() as conn:
        done = conn.execute(recovery_actions.update().where(
            recovery_actions.c.id == action_id, recovery_actions.c.status == "awaiting_approval",
        ).values(**values)).rowcount
        if not done:
            raise HTTPException(409, "This action is no longer waiting for a decision")
        audit.append(conn, f"recovery_{decision}d", {"action_id": action_id, "by": user}, now)
    return {"ok": True, "status": status}


@app.post("/api/incidents/{incident_id}/acknowledge")
def acknowledge(incident_id: int, user: Annotated[str, Depends(writer)]) -> dict:
    now = datetime.now(timezone.utc)
    with get_engine().begin() as conn:
        done = conn.execute(incidents.update().where(
            incidents.c.id == incident_id, incidents.c.acknowledged_at.is_(None),
        ).values(acknowledged_at=now, acknowledged_by=user)).rowcount
        if not done:
            raise HTTPException(409, "This incident was already acknowledged or does not exist")
        conn.execute(notifications.update().where(
            notifications.c.incident_id == incident_id, notifications.c.acknowledged_at.is_(None),
        ).values(acknowledged_at=now, acknowledged_by=user))
        audit.append(conn, "incident_acknowledged", {"incident": incident_id, "by": user}, now)
    return {"ok": True}


@app.get("/api/incidents")
def incident_history(
    _: Annotated[str, Depends(operator)], status: str = "", severity: str = "", family: str = "",
    node: str = "", q: str = "", limit: int = 100,
) -> dict:
    now = datetime.now(timezone.utc)
    query = sa.select(incidents)
    if status in {"open", "resolved"}:
        query = query.where(incidents.c.status == status)
    if severity in RANK:
        query = query.where(incidents.c.severity == severity)
    if family in FAMILY_NAMES:
        query = query.where(incidents.c.family == family)
    if node:
        query = query.where(incidents.c.node_id == node)
    if q.strip():
        like = f"%{q.strip()[:80]}%"
        query = query.where(sa.or_(incidents.c.title.ilike(like), incidents.c.summary.ilike(like),
                                   incidents.c.category.ilike(like)))
    with get_engine().connect() as conn:
        rows = conn.execute(query.order_by(incidents.c.noticed_at.desc()).limit(max(1, min(limit, 500)))).mappings().all()
        ids = [r["id"] for r in rows]
        by_incident: dict[int, list] = defaultdict(list)
        if ids:
            for a in conn.execute(sa.select(recovery_actions).where(recovery_actions.c.incident_id.in_(ids))
                                  .order_by(recovery_actions.c.id)).mappings():
                by_incident[a["incident_id"]].append(a)
        health = {(r.node_id, f"{r.kind}:{r.name}"): r.status for r in conn.execute(
            sa.select(resources.c.node_id, resources.c.kind, resources.c.name, resources.c.status))}
        totals = dict(conn.execute(sa.select(incidents.c.severity, sa.func.count()).group_by(incidents.c.severity)).all())
        families = dict(conn.execute(sa.select(incidents.c.family, sa.func.count()).group_by(incidents.c.family)).all())
    return {"incidents": [_incident(r, by_incident[r["id"]], now, health) for r in rows],
            "by_severity": {k: totals.get(k, 0) for k in RANK},
            "by_family": {k: families.get(k, 0) for k in FAMILY_NAMES}}


@app.get("/api/incidents/{incident_id}/recovery-report")
def recovery_report(incident_id: int, _: Annotated[str, Depends(operator)], format: str = "json"):
    with get_engine().connect() as conn:
        data = build_recovery_report(conn, incident_id)
    if data is None:
        raise HTTPException(404, "No incident with that number")
    if format == "txt":
        return PlainTextResponse(render_recovery_text(data), headers={
            "Content-Disposition": f'attachment; filename="recovery-report-incident-{incident_id}.txt"'
        })
    return JSONResponse(data)


# Resources, backups and recovery history -------------------------------------------------

@app.get("/api/metrics")
def metric_series(_: Annotated[str, Depends(operator)], node: str = "", minutes: int = 30) -> dict:
    since = datetime.now(timezone.utc) - timedelta(minutes=max(5, min(minutes, 24 * 60)))
    with get_engine().connect() as conn:
        if not node:
            node = conn.execute(sa.select(nodes.c.id).order_by(nodes.c.last_seen.desc().nulls_last()).limit(1)).scalar() or ""
        rows = conn.execute(sa.select(metrics.c.ts, metrics.c.cpu, metrics.c.mem, metrics.c.disk).where(
            metrics.c.node_id == node, metrics.c.ts >= since).order_by(metrics.c.ts)).all()
    step = max(1, len(rows) // 180)
    rows = rows[::step]
    return {"node": node, "points": [{"ts": _iso(r.ts), "cpu": r.cpu, "mem": r.mem, "disk": r.disk} for r in rows]}


@app.get("/api/resources")
def resource_view(_: Annotated[str, Depends(operator)], node: str = "") -> dict:
    with get_engine().connect() as conn:
        q = sa.select(resources).order_by(resources.c.node_id, resources.c.kind, resources.c.name)
        e = sa.select(resource_events).order_by(resource_events.c.id.desc()).limit(80)
        b = sa.select(backups).where(backups.c.present).order_by(backups.c.created_at.desc(), backups.c.location)
        if node:
            q, e, b = (q.where(resources.c.node_id == node), e.where(resource_events.c.node_id == node),
                       b.where(backups.c.node_id == node))
        rows = conn.execute(q).mappings().all()
        events = conn.execute(e).mappings().all()
        copies = conn.execute(b.limit(60)).mappings().all()
        agents = {r.id: r.agent or {} for r in conn.execute(sa.select(nodes.c.id, nodes.c.agent))}
    return {
        "resources": [{
            "node": r["node_id"], "kind": r["kind"], "name": r["name"], "target": r["target"], "status": r["status"],
            "critical": r["critical"], "detail": r["detail"], "checked_at": _iso(r["checked_at"]),
            "changed_at": _iso(r["changed_at"]),
        } for r in rows],
        "events": [{
            "ts": _iso(ev["ts"]), "node": ev["node_id"], "kind": ev["kind"], "name": ev["name"],
            "status": ev["status"], "previous": ev["previous"], "reason": (ev["detail"] or {}).get("reason"),
        } for ev in events],
        "backups": [{
            "node": c["node_id"], "backup_id": c["backup_id"], "location": c["location"], "path": c["path"],
            "created_at": _iso(c["created_at"]), "sha256": c["sha256"], "size_bytes": c["size_bytes"],
            "files": c["files"], "databases": c["databases"], "reason": c["reason"], "clean": c["clean"],
            "clean_note": c["clean_note"], "verified_at": _iso(c["verified_at"]), "verify_ok": c["verify_ok"],
        } for c in copies],
        "agents": {k: {"top_processes": v.get("top_processes") or [], "process_count": v.get("process_count"),
                       "next_backup": v.get("next_backup"), "backup_every_s": v.get("backup_every_s"),
                       "protected": v.get("protected") or [], "offsite": v.get("offsite"),
                       "data_mode": v.get("data_mode"), "sandbox": v.get("sandbox")} for k, v in agents.items()},
    }


ADMIN_TASKS = {"backup_snapshot", "verify_backups", "accept_baseline"}


class Task(BaseModel):
    action: str = Field(max_length=32)


@app.post("/api/nodes/{node_id}/tasks")
def admin_task(node_id: str, body: Task, user: Annotated[str, Depends(writer)]) -> dict:
    if body.action not in ADMIN_TASKS:
        raise HTTPException(422, "Choose backup_snapshot, verify_backups or accept_baseline")
    now = datetime.now(timezone.utc)
    with get_engine().begin() as conn:
        if not conn.execute(sa.select(nodes.c.id).where(nodes.c.id == node_id)).first():
            raise HTTPException(404, "No node with that name")
        action_id = conn.execute(recovery_actions.insert().values(
            incident_id=None, node_id=node_id, action=body.action, arg=None, status="pending",
            created_at=now, expires_at=now + timedelta(seconds=policy().recovery.action_ttl_s),
            params={"reason": f"requested by {user}"}, decided_by=user,
        ).returning(recovery_actions.c.id)).scalar_one()
        audit.append(conn, "admin_task", {"node": node_id, "action": body.action, "action_id": action_id, "by": user}, now)
    return {"ok": True, "id": action_id}


@app.get("/api/recovery")
def recovery_history(_: Annotated[str, Depends(operator)], node: str = "", status: str = "", limit: int = 200) -> dict:
    query = sa.select(recovery_actions, incidents.c.title, incidents.c.severity).select_from(
        recovery_actions.outerjoin(incidents, incidents.c.id == recovery_actions.c.incident_id))
    if node:
        query = query.where(recovery_actions.c.node_id == node)
    if status:
        query = query.where(recovery_actions.c.status == status)
    with get_engine().connect() as conn:
        rows = conn.execute(query.order_by(recovery_actions.c.id.desc()).limit(max(1, min(limit, 500)))).mappings().all()
        stats = dict(conn.execute(sa.select(recovery_actions.c.status, sa.func.count())
                                  .group_by(recovery_actions.c.status)).all())
        verified = conn.execute(sa.select(sa.func.count()).select_from(recovery_actions).where(
            recovery_actions.c.verified.is_(True))).scalar()
    return {"actions": [{**_action(r), "incident_title": r["title"], "incident_severity": r["severity"]} for r in rows],
            "stats": {**stats, "verified": verified}}


# Simulations -------------------------------------------------------------------------------

class SimulationRequest(BaseModel):
    node: str = Field(max_length=64)
    scenario: str = Field(max_length=32)


@app.get("/api/simulations")
def simulation_list(_: Annotated[str, Depends(operator)]) -> dict:
    with get_engine().connect() as conn:
        runs = conn.execute(sa.select(simulations).order_by(simulations.c.id.desc()).limit(40)).mappings().all()
        agents = {r.id: (r.agent or {}) for r in conn.execute(sa.select(nodes.c.id, nodes.c.agent))}
    return {
        "scenarios": scenario_list(),
        "nodes": [{"id": k, "allowed": bool(v.get("simulations")), "sandbox": v.get("sandbox")} for k, v in agents.items()],
        "runs": [{"id": r["id"], "node": r["node_id"], "scenario": r["scenario"], "status": r["status"],
                  "created_at": _iso(r["created_at"]), "finished_at": _iso(r["finished_at"]),
                  "output": r["output"], "requested_by": r["requested_by"]} for r in runs],
    }


@app.post("/api/simulations")
def request_simulation(body: SimulationRequest, user: Annotated[str, Depends(writer)]) -> dict:
    known = {s["id"] for s in scenario_list()}
    if body.scenario not in known:
        raise HTTPException(422, "Unknown simulation")
    now = datetime.now(timezone.utc)
    with get_engine().begin() as conn:
        record = conn.execute(sa.select(nodes).where(nodes.c.id == body.node)).mappings().first()
        if record is None:
            raise HTTPException(404, "No node with that name")
        if body.scenario == "natural_disaster":
            if record["lat"] is None or record["lon"] is None:
                raise HTTPException(409, "This node has no location, so a hazard alert cannot be placed near it")
            from ..hazards.feeds import ParsedHazard
            from .hazards import store

            store(conn, [ParsedHazard(
                source="drill", external_id=f"drill-{uuid.uuid4().hex[:12]}", hazard_type="earthquake",
                severity="severe", title=f"DRILL severe earthquake alert near {body.node}",
                lat=record["lat"] + 0.05, lon=record["lon"] + 0.05, radius_km=150.0, verified=True,
                starts_at=now - timedelta(minutes=1), expires_at=now + timedelta(minutes=30), raw={"drill": True},
            )])
            sim_id = conn.execute(simulations.insert().values(
                node_id=body.node, scenario=body.scenario, status="done", requested_by=user, created_at=now,
                claimed_at=now, finished_at=now,
                output="Recorded a practice severe earthquake alert 7 km from this node. It expires in 30 minutes.",
            ).returning(simulations.c.id)).scalar_one()
        else:
            if not (record["agent"] or {}).get("simulations"):
                raise HTTPException(409, "This node's agent does not allow simulations. Set allow_simulations "
                                         "and a sandbox in its agent.json.")
            sim_id = conn.execute(simulations.insert().values(
                node_id=body.node, scenario=body.scenario, status="pending", requested_by=user, created_at=now,
            ).returning(simulations.c.id)).scalar_one()
        audit.append(conn, "simulation_requested", {"simulation": sim_id, "node": body.node,
                                                    "scenario": body.scenario, "by": user}, now)
    return {"ok": True, "id": sim_id}


# Notifications -------------------------------------------------------------------------------

@app.get("/api/notifications")
def notification_list(_: Annotated[str, Depends(operator)], limit: int = 100) -> dict:
    with get_engine().connect() as conn:
        rows = conn.execute(sa.select(notifications).where(notifications.c.channel == "dashboard")
                            .order_by(notifications.c.id.desc()).limit(max(1, min(limit, 300)))).mappings().all()
        external = conn.execute(sa.select(notifications.c.incident_id, notifications.c.subject, notifications.c.channel,
                                          notifications.c.status, notifications.c.last_error)
                                .where(notifications.c.channel != "dashboard")
                                .order_by(notifications.c.id.desc()).limit(300)).all()
        unread = conn.execute(sa.select(sa.func.count()).select_from(notifications).where(
            notifications.c.channel == "dashboard", notifications.c.acknowledged_at.is_(None))).scalar()
    sent: dict[tuple, list] = defaultdict(list)
    for e in external:
        sent[(e.incident_id, e.subject)].append({"channel": e.channel, "status": e.status, "error": e.last_error})
    return {"unread": unread, "notifications": [{
        "id": r["id"], "incident": r["incident_id"], "subject": r["subject"], "body": r["body"],
        "severity": r["severity"], "kind": r["kind"], "created_at": _iso(r["created_at"]),
        "acknowledged_at": _iso(r["acknowledged_at"]), "acknowledged_by": r["acknowledged_by"],
        "delivery": sent.get((r["incident_id"], r["subject"]), []),
    } for r in rows]}


@app.post("/api/notifications/{notification_id}/acknowledge")
def acknowledge_notification(notification_id: int, user: Annotated[str, Depends(writer)]) -> dict:
    now = datetime.now(timezone.utc)
    with get_engine().begin() as conn:
        done = conn.execute(notifications.update().where(
            notifications.c.id == notification_id, notifications.c.acknowledged_at.is_(None),
        ).values(acknowledged_at=now, acknowledged_by=user)).rowcount
    if not done:
        raise HTTPException(409, "Already acknowledged")
    return {"ok": True}


@app.post("/api/notifications/acknowledge-all")
def acknowledge_all(user: Annotated[str, Depends(writer)]) -> dict:
    now = datetime.now(timezone.utc)
    with get_engine().begin() as conn:
        count = conn.execute(notifications.update().where(
            notifications.c.channel == "dashboard", notifications.c.acknowledged_at.is_(None),
        ).values(acknowledged_at=now, acknowledged_by=user)).rowcount
    return {"ok": True, "acknowledged": count}


# Compliance ----------------------------------------------------------------------

@app.get("/api/compliance")
def compliance(_: Annotated[str, Depends(operator)]) -> dict:
    now = datetime.now(timezone.utc)
    pol = policy()
    with get_engine().connect() as conn:
        rows = conn.execute(sa.select(incidents).where(incidents.c.certin_type.is_not(None))
                            .order_by(incidents.c.noticed_at.desc()).limit(100)).mappings().all()
        oldest = conn.execute(sa.select(sa.func.min(audit_log.c.ts))).scalar()
        node_rows = conn.execute(sa.select(nodes.c.id, nodes.c.clock_skew_s, nodes.c.agent)).all()
    return {
        "incidents": [_incident(r, [], now) for r in rows],
        "retention_days": pol.compliance.retention_days,
        "records_since": _iso(oldest),
        "profile_version": pol.profile_version,
        "clocks": [{
            "node": r.id, "skew_s": r.clock_skew_s, "ntp_synced": (r.agent or {}).get("ntp_synced"),
            "ok": r.clock_skew_s is not None and abs(r.clock_skew_s) <= pol.compliance.max_clock_skew_s,
        } for r in node_rows],
    }


@app.post("/api/compliance/verify")
def verify_records(_: Annotated[str, Depends(writer)]) -> dict:
    horizon = datetime.now(timezone.utc) - timedelta(days=policy().compliance.retention_days)
    with get_engine().connect() as conn:
        result = audit.verify(conn, os.environ.get("AUDIT_ANCHOR_PATH"), log_horizon=horizon)
    return {"ok": result.ok, "entries": result.entries, "batches": result.batches,
            "head": result.head_hash[:16], "problems": result.problems[:20]}


@app.get("/api/incidents/{incident_id}/report")
def report(incident_id: int, _: Annotated[str, Depends(operator)], format: str = "json"):
    with get_engine().connect() as conn:
        data = build_report(conn, incident_id)
    if data is None:
        raise HTTPException(404, "No incident with that number")
    if format == "txt":
        return PlainTextResponse(render_text(data), headers={
            "Content-Disposition": f'attachment; filename="cert-in-draft-incident-{incident_id}.txt"'
        })
    return JSONResponse(data)


# Crisis reports ------------------------------------------------------------------

def _corroborate(conn: sa.Connection, lat: float | None, lon: float | None, hazard_type: str,
                 now: datetime) -> dict | None:
    if lat is None or lon is None:
        return None
    cfg = policy().verification
    rows = conn.execute(sa.select(hazard_events).where(
        hazard_events.c.verified, hazard_events.c.lat.is_not(None),
        hazard_events.c.expires_at >= now - timedelta(hours=cfg.corroboration_hours),
        hazard_events.c.starts_at <= now,
    )).mappings().all()
    best = None
    for h in rows:
        related = hazard_type == "other" or h["hazard_type"] == hazard_type or any(
            hazard_type in group and h["hazard_type"] in group for group in RELATED
        )
        if not related:
            continue
        distance = haversine_km(lat, lon, h["lat"], h["lon"])
        if distance <= max(cfg.corroboration_km, h["radius_km"]) and (best is None or distance < best["distance_km"]):
            best = {"id": h["id"], "title": h["title"], "source": h["source"], "distance_km": round(distance)}
    return best


@app.post("/api/reports")
def submit_report(
    user: Annotated[str, Depends(writer)],
    text: Annotated[str | None, Form(max_length=5000)] = None,
    image: Annotated[UploadFile | None, File()] = None,
) -> dict:
    now = datetime.now(timezone.utc)
    text = (text or "").strip() or None
    raw = image.file.read(8 * 1024 * 1024 + 1) if image else b""
    if len(raw) > 8 * 1024 * 1024:
        raise HTTPException(413, "Image larger than 8 MB")
    if not text and not raw:
        raise HTTPException(422, "Add a description, a photo, or both")

    files = {"image": ("upload", raw, "application/octet-stream")} if raw else None
    try:
        reply = httpx.post(
            os.environ.get("CLASSIFIER_URL", "http://classifier:8002") + "/predict",
            data={"text": text} if text else {}, files=files,
            headers={"X-Internal-Token": env("CLASSIFIER_TOKEN")}, timeout=60,
        )
    except httpx.HTTPError as exc:
        raise HTTPException(503, "The assessment service is not reachable. Try again shortly.") from exc
    if reply.status_code != 200:
        detail = reply.json().get("detail", "The assessment failed") if reply.headers.get(
            "content-type", "").startswith("application/json") else "The assessment failed"
        raise HTTPException(reply.status_code if reply.status_code < 500 else 503, detail)
    result = reply.json()

    relative = None
    if raw:
        # Re-encoding removes EXIF, including any GPS position of the person who took the photo.
        directory = Path(os.environ.get("REPORT_IMAGE_DIR", "data/report_images"))
        directory.mkdir(parents=True, exist_ok=True)
        relative = f"{uuid.uuid4().hex}.jpg"
        picture = Image.open(io.BytesIO(raw)).convert("RGB")
        picture.thumbnail((1600, 1600))
        picture.save(directory / relative, "JPEG", quality=85)

    area = covering_area(text or "")
    lat, lon, radius, place = (area[0], area[1], area[2], area[3]) if area else (None, None, None, None)
    hazard_type = hazard_type_from_text(text or "")
    text_hash = hashlib.sha256(" ".join((text or "").lower().split()).encode()).hexdigest() if text else None

    with get_engine().begin() as conn:
        duplicate = None
        if text_hash:
            duplicate = conn.execute(sa.select(crisis_reports.c.id).where(
                crisis_reports.c.text_hash == text_hash,
                crisis_reports.c.created_at >= now - timedelta(hours=72),
            ).order_by(crisis_reports.c.id).limit(1)).scalar()
        official = _corroborate(conn, lat, lon, hazard_type, now)
        verification = "corroborated" if official else ("duplicate" if duplicate else "unverified")
        advice = recommend(result["severity"], hazard_type, result["reliability"], verification)
        stored = {k: v for k, v in result.items() if k != "explanation"}
        stored["explanation_terms"] = result.get("explanation", {}).get("text_terms")
        stored["advice"] = advice
        stored["official_match"] = official
        report_id = conn.execute(crisis_reports.insert().values(
            text=text, text_hash=text_hash, image_path=relative, severity=result["severity"],
            reliability=result["reliability"], result=stored, hazard_type=hazard_type, location=place,
            lat=lat, lon=lon, verification=verification, duplicate_of=duplicate, submitted_by=user,
        ).returning(crisis_reports.c.id)).scalar_one()
        audit.append(conn, "crisis_report", {
            "report": report_id, "severity": result["severity"], "verification": verification,
            "model": result["model_version"],
        }, now)
        # The bridge to monitoring. Unverified reports reach the correlation engine as
        # context only, and engine rule 3 stops them ever raising severity.
        if lat is not None and not duplicate and result["severity"] != "little_or_no_damage":
            conn.execute(hazard_events.insert().values(
                source="citizen", external_id=f"report-{report_id}", hazard_type=hazard_type,
                severity="severe" if result["severity"] == "severe_damage" else "moderate",
                title=f"{result['severity_label']} damage reported in {place}", lat=lat, lon=lon,
                radius_km=radius, verified=False, starts_at=now, expires_at=now + timedelta(hours=24),
                raw={"report": report_id},
            ))
    return {**result, "id": report_id, "hazard_type": hazard_type, "location": place,
            "verification": verification, "official_match": official, "advice": advice,
            "duplicate_of": duplicate}


@app.get("/api/reports")
def list_reports(_: Annotated[str, Depends(operator)]) -> dict:
    with get_engine().connect() as conn:
        rows = conn.execute(sa.select(crisis_reports).order_by(crisis_reports.c.id.desc()).limit(50)).mappings().all()
    return {"reports": [{
        "id": r["id"], "created_at": _iso(r["created_at"]), "text": r["text"], "severity": r["severity"],
        "severity_label": r["result"].get("severity_label"), "reliability": r["reliability"],
        "location": r["location"], "hazard_type": r["hazard_type"], "verification": r["verification"],
        "has_image": bool(r["image_path"]), "advice": r["result"].get("advice"),
    } for r in rows]}


@app.get("/api/reports/{report_id}/image")
def report_image(report_id: int, _: Annotated[str, Depends(operator)]):
    with get_engine().connect() as conn:
        relative = conn.execute(sa.select(crisis_reports.c.image_path).where(crisis_reports.c.id == report_id)).scalar()
    if not relative:
        raise HTTPException(404, "This report has no photo")
    return FileResponse(Path(os.environ.get("REPORT_IMAGE_DIR", "data/report_images")) / Path(relative).name,
                        media_type="image/jpeg")


@app.get("/api/model")
def model_status(_: Annotated[str, Depends(operator)]) -> dict:
    try:
        reply = httpx.get(os.environ.get("CLASSIFIER_URL", "http://classifier:8002") + "/healthz", timeout=5)
        return reply.json()
    except (httpx.HTTPError, ValueError):
        return {"ok": False, "error": "The assessment service is not reachable"}
