"""CERT-In incident report drafts.

Based on the CERT-In Directions of 28 April 2022: report within 6 hours of noticing,
to incident@cert-in.org.in, for the incident types in Annexure I, with logs on request.

This module prepares a draft and tracks the deadline. It never sends anything: an
authorised Point of Contact reviews and files the report, because deciding that an
incident is reportable is a legal call. Check the current form and format on
https://www.cert-in.org.in before filing.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import sqlalchemy as sa

from ..db import detections, hazard_events, incidents, log_events, nodes, recovery_actions

REPORT_TO = "incident@cert-in.org.in"
ANNEXURE_I = [
    "Targeted scanning/probing of critical networks/systems",
    "Compromise of critical systems/information",
    "Unauthorized access of IT systems/data",
    "Defacement of website or intrusion into a website",
    "Malicious code attacks (virus, worm, trojan, bots, spyware, ransomware, cryptominers)",
    "Attacks on servers such as database, mail and DNS and network devices such as routers",
    "Identity theft, spoofing and phishing attacks",
    "Denial of Service (DoS) and Distributed Denial of Service (DDoS) attacks",
    "Attacks on critical infrastructure, SCADA and operational technology systems and wireless networks",
    "Data breach",
    "Data leak",
    "Attacks on cloud computing systems, servers, software or applications",
    "Attacks on systems related to AI and machine learning",
]


def build_report(conn: sa.Connection, incident_id: int, now: datetime | None = None,
                 log_lines: int = 200) -> dict | None:
    now = now or datetime.now(timezone.utc)
    inc = conn.execute(sa.select(incidents).where(incidents.c.id == incident_id)).mappings().first()
    if inc is None:
        return None
    node = conn.execute(sa.select(nodes).where(nodes.c.id == inc["node_id"])).mappings().first()
    start = inc["noticed_at"] - timedelta(minutes=30)
    end = (inc["resolved_at"] or now)
    logs = conn.execute(
        sa.select(log_events.c.ts, log_events.c.source, log_events.c.line)
        .where(log_events.c.node_id == inc["node_id"], log_events.c.ts.between(start, end))
        .order_by(log_events.c.ts.desc()).limit(log_lines)
    ).all()
    dets = conn.execute(
        sa.select(detections).where(
            detections.c.node_id == inc["node_id"], detections.c.ts.between(start, end)
        ).order_by(detections.c.ts).limit(200)
    ).mappings().all()
    actions = conn.execute(
        sa.select(recovery_actions).where(recovery_actions.c.incident_id == incident_id)
        .order_by(recovery_actions.c.id)
    ).mappings().all()
    hazards = []
    if inc["hazard_ids"]:
        hazards = conn.execute(
            sa.select(hazard_events).where(hazard_events.c.id.in_(inc["hazard_ids"]))
        ).mappings().all()

    deadline = inc["certin_deadline"]
    skew = node["clock_skew_s"] if node else None
    return {
        "status": "DRAFT, not filed. Review before sending.",
        "report_to": REPORT_TO,
        "reportable_type": inc["certin_type"],
        "reportable_note": (
            "This category maps to an Annexure I type. The Point of Contact decides whether to file."
            if inc["certin_type"] else
            "This category is not mapped to an Annexure I type. No CERT-In filing is suggested."
        ),
        "deadline": deadline.isoformat() if deadline else None,
        "time_remaining_s": (deadline - now).total_seconds() if deadline else None,
        "reported_at": inc["certin_reported_at"].isoformat() if inc["certin_reported_at"] else None,
        "reference": inc["certin_reference"],
        "generated_at": now.isoformat(),
        "incident": {
            "id": inc["id"],
            "title": inc["title"],
            "description": inc["summary"],
            "severity": inc["severity"],
            "family": inc["family"],
            "risk_score": inc["risk_score"],
            "status": inc["status"],
            "noticed_at": inc["noticed_at"].isoformat(),
            "last_signal_at": inc["last_signal_at"].isoformat(),
            "resolved_at": inc["resolved_at"].isoformat() if inc["resolved_at"] else None,
            "reasons": inc["reasons"],
        },
        "affected_system": {
            "node": inc["node_id"],
            "hostname": node["hostname"] if node else None,
            "region": node["region"] if node else None,
            "clock_skew_s": skew,
            "ntp_synchronised": (node["agent"] or {}).get("ntp_synced") if node else None,
        },
        "actions_taken": [
            {
                "action": a["action"], "target": a["arg"], "status": a["status"],
                "simulated": a["dry_run"], "exit_code": a["exit_code"], "verified": a["verified"],
                "finished_at": a["finished_at"].isoformat() if a["finished_at"] else None,
            } for a in actions
        ],
        "related_hazards": [
            {"source": h["source"], "title": h["title"], "severity": h["severity"]} for h in hazards
        ],
        "detections": [
            {"ts": d["ts"].isoformat(), "kind": d["modality"], "name": d["name"], "detail": d["attrs"]}
            for d in dets
        ],
        "log_extract": [
            {"ts": l.ts.isoformat(), "source": l.source, "line": l.line} for l in reversed(logs)
        ],
        "to_complete_by_hand": [
            "Organisation name and address",
            "Point of Contact name, designation, phone and email",
            "Business impact and data affected",
            "Confirm the incident type against the current CERT-In form",
        ],
    }


def render_text(report: dict) -> str:
    inc = report["incident"]
    system = report["affected_system"]
    out = [
        "CERT-IN INCIDENT REPORT DRAFT",
        report["status"],
        f"Send to: {report['report_to']}",
        f"Deadline: {report['deadline'] or 'not applicable'}",
        "",
        f"Incident type (Annexure I): {report['reportable_type'] or 'not mapped'}",
        f"Title: {inc['title']}",
        f"Severity: {inc['severity']}, risk score {inc.get('risk_score')}/100, "
        f"{(inc.get('family') or 'unclassified').replace('_', '-')} disaster",
        f"Description: {inc['description']}",
        f"Noticed at: {inc['noticed_at']}",
        f"Status: {inc['status']}",
        "",
        "Affected system",
        f"  Node: {system['node']}",
        f"  Hostname: {system['hostname']}",
        f"  Region: {system['region']}",
        f"  Clock skew at last report: {system['clock_skew_s']} s",
        f"  Clock synchronised by NTP: {system['ntp_synchronised']}",
        "",
        "Why this was raised",
        *[f"  - {r}" for r in inc["reasons"]],
        "",
        "Actions taken",
        *([f"  - {a['action']} {a['target'] or ''}: {a['status']}"
           f"{' (simulated)' if a['simulated'] else ''}"
           f"{'' if a.get('verified') is None else (', verified' if a['verified'] else ', not verified')}"
           for a in report["actions_taken"]] or ["  None"]),
        "",
        "Complete by hand before sending",
        *[f"  - {x}" for x in report["to_complete_by_hand"]],
        "",
        f"Log extract ({len(report['log_extract'])} lines)",
        *[f"  {l['ts']} {l['source']} {l['line']}" for l in report["log_extract"]],
    ]
    return "\n".join(out) + "\n"


# Recovery reports (brief section 10) ---------------------------------------------------

ACTION_LABELS = {
    "preserve_evidence": "Preserve evidence", "backup_snapshot": "Take a backup", "clear_cache": "Clear caches",
    "restart_service": "Restart service", "isolate_ip": "Block address", "isolate_host": "Isolate this host",
    "restore_files": "Restore files from backup", "restore_database": "Restore database from backup",
    "quarantine_files": "Quarantine encrypted files", "switch_server": "Switch to standby server",
    "stop_process": "Stop process", "verify_backups": "Verify backups", "accept_baseline": "Accept current files",
}


def build_recovery_report(conn: sa.Connection, incident_id: int, now: datetime | None = None) -> dict | None:
    from ..config import policy
    from ..db import resource_events, resources

    now = now or datetime.now(timezone.utc)
    inc = conn.execute(sa.select(incidents).where(incidents.c.id == incident_id)).mappings().first()
    if inc is None:
        return None
    keys = inc["attrs"].get("resources") or []
    current = {}
    for r in conn.execute(sa.select(resources).where(resources.c.node_id == inc["node_id"])).mappings():
        current[f"{r['kind']}:{r['name']}"] = r
    history = conn.execute(sa.select(resource_events).where(
        resource_events.c.node_id == inc["node_id"],
        resource_events.c.ts >= inc["noticed_at"] - timedelta(minutes=5),
        resource_events.c.ts <= (inc["resolved_at"] or now) + timedelta(minutes=1),
    ).order_by(resource_events.c.id).limit(300)).mappings().all()
    actions = conn.execute(sa.select(recovery_actions).where(recovery_actions.c.incident_id == incident_id)
                           .order_by(recovery_actions.c.id)).mappings().all()
    unrecovered = []
    for a in actions:
        unrecovered += (a["details"] or {}).get("failed", [])
    cat = policy().category(inc["category"])
    steps = [{
        "step": ACTION_LABELS.get(a["action"], a["action"]), "action": a["action"], "target": a["arg"],
        "status": a["status"], "simulated": a["dry_run"], "verified": a["verified"],
        "verification": a["verification"], "approval": a["approval_reason"], "decided_by": a["decided_by"],
        "finished_at": a["finished_at"].isoformat() if a["finished_at"] else None,
        "output": (a["output"] or "")[-2500:],
    } for a in actions]
    done = [s for s in steps if s["status"] == "done"]
    if not steps:
        outcome = "No automatic recovery applies to this incident. It was recorded and the right people were told."
    elif inc["recovered_at"]:
        outcome = inc["recovery_outcome"] or "Recovered and verified."
    elif inc["recovery_outcome"]:
        outcome = inc["recovery_outcome"]
    else:
        outcome = f"In progress: {len(done)} of {len(steps)} steps done."
    return {
        "generated_at": now.isoformat(),
        "incident": {
            "id": inc["id"], "title": inc["title"], "summary": inc["summary"], "node": inc["node_id"],
            "category": cat.label, "family": inc["family"], "severity": inc["severity"],
            "risk_score": inc["risk_score"], "risk_factors": inc["risk_factors"] or [],
            "status": inc["status"], "noticed_at": inc["noticed_at"].isoformat(),
            "acknowledged_at": inc["acknowledged_at"].isoformat() if inc["acknowledged_at"] else None,
            "acknowledged_by": inc["acknowledged_by"],
            "recovered_at": inc["recovered_at"].isoformat() if inc["recovered_at"] else None,
            "resolved_at": inc["resolved_at"].isoformat() if inc["resolved_at"] else None,
            "reasons": inc["reasons"],
        },
        "affected_resources": [{
            "resource": k, "status_now": current[k]["status"] if k in current else "unknown",
            "target": current[k]["target"] if k in current else None,
        } for k in keys],
        "availability_history": [{
            "ts": h["ts"].isoformat(), "resource": f"{h['kind']}:{h['name']}", "from": h["previous"], "to": h["status"],
        } for h in history if not keys or f"{h['kind']}:{h['name']}" in keys],
        "steps": steps,
        "outcome": outcome,
        "not_recovered": sorted(set(unrecovered)),
        "honesty_note": ("Files listed as not recovered had no verified clean backup. They cannot be restored "
                         "from backups, and this report does not claim otherwise." if unrecovered else None),
    }


def render_recovery_text(report: dict) -> str:
    inc = report["incident"]
    family = (inc["family"] or "").replace("_", "-")
    out = [
        "DISASTER SENTINEL RECOVERY REPORT",
        f"Generated: {report['generated_at']}",
        "",
        f"Incident {inc['id']}: {inc['title']}",
        f"Node: {inc['node']}",
        f"Type: {inc['category']} ({family} disaster)",
        f"Severity: {inc['severity']}, risk score {inc['risk_score']}/100",
        *[f"  - {f}" for f in inc["risk_factors"]],
        f"Noticed: {inc['noticed_at']}",
        f"Acknowledged: {inc['acknowledged_at'] or 'not yet'}{' by ' + inc['acknowledged_by'] if inc['acknowledged_by'] else ''}",
        f"Recovered: {inc['recovered_at'] or 'not yet'}",
        f"Closed: {inc['resolved_at'] or 'still open'}",
        "",
        "What happened",
        f"  {inc['summary']}",
        *[f"  - {r}" for r in inc["reasons"]],
        "",
        "Affected resources",
        *([f"  - {r['resource']}: now {r['status_now']}" for r in report["affected_resources"]] or ["  None recorded"]),
        "",
        "Recovery steps",
    ]
    for i, s in enumerate(report["steps"], 1):
        state = s["status"] + (", simulated" if s["simulated"] else "")
        check = "" if s["verified"] is None else (" VERIFIED" if s["verified"] else " NOT VERIFIED")
        out.append(f"  {i}. {s['step']}{' ' + s['target'] if s['target'] else ''}: {state}{check}")
        if s["verification"]:
            out.append(f"     Check: {s['verification']}")
        if s["approval"]:
            out.append(f"     Approval: {s['approval']}{' Decided by ' + s['decided_by'] + '.' if s['decided_by'] else ''}")
        for line in (s["output"] or "").strip().splitlines()[:12]:
            out.append(f"     {line}")
    if not report["steps"]:
        out.append("  None")
    out += ["", "Outcome", f"  {report['outcome']}"]
    if report["not_recovered"]:
        out += ["", "Not recovered", *[f"  - {f}" for f in report["not_recovered"]], f"  {report['honesty_note']}"]
    out += ["", "Availability history", *([f"  {h['ts']} {h['resource']}: {h['from'] or 'new'} -> {h['to']}"
                                         for h in report["availability_history"]] or ["  No changes recorded"])]
    return "\n".join(out) + "\n"
