"""Policy-driven recovery engine and notification broadcaster (slide 12, steps 3 and 4).

This worker never runs a command. It writes actions into the repository, and the
agent on the affected node collects them over its outbound connection, re-checks
them against its own local allowlist, and runs recovery.sh. A compromised central
server therefore cannot run arbitrary commands on a node.
"""
from __future__ import annotations

import json
import logging
import os
import re
import smtplib
import ssl
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

import sqlalchemy as sa

from ..compliance import audit
from ..config import Policy, policy
from ..correlation.risk import RANK, raise_risk
from ..db import get_engine, incidents, notifications, recovery_actions
from ..detection.signatures import valid_ip

log = logging.getLogger("sentinel.recovery")
_SERVICE = re.compile(r"^[A-Za-z0-9@._-]{1,120}$")
_NAME = re.compile(r"^[A-Za-z0-9._-]{1,120}$")
# Only actions that repeat the same fix are rate-limited. A verified restore is safe to repeat.
COOLDOWN_ACTIONS = {"restart_service", "clear_cache", "isolate_ip", "isolate_host", "stop_process"}
ACTION_NAMES = {
    "preserve_evidence": "Preserve evidence", "backup_snapshot": "Take a backup", "clear_cache": "Clear caches",
    "restart_service": "Restart service", "isolate_ip": "Block address", "isolate_host": "Isolate this host",
    "restore_files": "Restore files from backup", "restore_database": "Restore database from backup",
    "quarantine_files": "Quarantine encrypted files", "switch_server": "Switch to standby server",
    "stop_process": "Stop process", "verify_backups": "Verify backups", "accept_baseline": "Accept current files",
}


def valid_arg(action: str, arg: str | None) -> bool:
    if action == "isolate_ip":
        return bool(arg and valid_ip(arg))
    if action == "restart_service":
        return bool(arg and _SERVICE.match(arg))
    if action in {"restore_database", "switch_server"}:
        return bool(arg and _NAME.match(arg))
    if action == "stop_process":
        return bool(arg and arg.isdigit())
    return arg is None


class RecoveryEngine:
    def __init__(self, engine: sa.Engine, pol: Policy | None = None):
        self.engine = engine
        self.policy = pol or policy()

    def _channels(self) -> list[str]:
        out = []
        if os.environ.get("SMTP_HOST") and os.environ.get("ALERT_EMAIL_TO"):
            out.append("email")
        if os.environ.get("SLACK_WEBHOOK_URL"):
            out.append("slack")
        if os.environ.get("SMS_WEBHOOK_URL"):
            out.append("sms")
        return out

    def _notify(self, conn: sa.Connection, incident_id: int | None, subject: str, body: str,
                severity: str = "HIGH", kind: str = "incident", now: datetime | None = None) -> None:
        """Every alert is shown on the dashboard. Email, Slack and SMS go out from the configured severity."""
        now = now or datetime.now(timezone.utc)
        conn.execute(notifications.insert().values(
            incident_id=incident_id, channel="dashboard", subject=subject, body=body, severity=severity,
            kind=kind, status="sent", sent_at=now, created_at=now,
        ))
        if RANK.get(severity, 0) < RANK[self.policy.alerts.external_min_severity]:
            return
        for channel in self._channels():
            conn.execute(notifications.insert().values(
                incident_id=incident_id, channel=channel, subject=subject, body=body, severity=severity,
                kind=kind, created_at=now,
            ))

    def _escalate(self, conn: sa.Connection, inc: dict, reason: str, now: datetime) -> None:
        if inc["escalated_at"] is not None:
            return
        conn.execute(incidents.update().where(incidents.c.id == inc["id"]).values(escalated_at=now))
        inc["escalated_at"] = now
        audit.append(conn, "escalated_to_human", {"incident": inc["id"], "reason": reason}, now)
        self._notify(conn, inc["id"], f"Action needed: {inc['title']} on {inc['node_id']}",
                     f"{inc['summary']}\n\nWhy a person is needed: {reason}",
                     severity=max(inc["severity"], "HIGH", key=lambda s: RANK.get(s, 0)), kind="escalation", now=now)

    def _incident_text(self, inc: dict) -> str:
        family = (inc.get("family") or "").replace("_", "-")
        return (f"{inc['summary']}\n\nSeverity: {inc['severity']}, risk score {inc.get('risk_score')}/100"
                f"{f', {family} disaster' if family else ''}.\nAffected system: {inc['node_id']}.\n"
                "Reasons:\n" + "\n".join(f"- {r}" for r in inc["reasons"]))

    def _plan(self, conn: sa.Connection, inc: dict, now: datetime) -> None:
        pb = self.policy.playbooks.get(inc["category"])
        conn.execute(incidents.update().where(incidents.c.id == inc["id"]).values(playbook_at=now))
        if pb is None:
            self._escalate(conn, inc, "No playbook covers this situation.", now)
            return

        self._notify(conn, inc["id"], f"{inc['severity']}: {inc['title']} on {inc['node_id']}",
                     self._incident_text(inc), severity=inc["severity"], kind="incident", now=now)
        ttl = timedelta(seconds=self.policy.recovery.action_ttl_s)
        cooldown = now - timedelta(seconds=self.policy.recovery.cooldown_s)
        critical = inc["severity"] == "CRITICAL"
        for step in pb.steps:
            arg = inc["attrs"].get(step.arg_from) if step.arg_from else None
            arg = str(arg) if arg is not None else None
            if step.optional and not arg:
                continue
            if not valid_arg(step.action, arg):
                audit.append(conn, "recovery_step_skipped", {
                    "incident": inc["id"], "action": step.action, "reason": "missing or invalid target",
                }, now)
                self._escalate(conn, inc, f"{step.action} has no valid target.", now)
                continue
            # Evidence is exempt: an earlier snapshot cannot contain a later breach.
            recent = None if step.action not in COOLDOWN_ACTIONS else conn.execute(
                sa.select(recovery_actions.c.id).where(
                    recovery_actions.c.node_id == inc["node_id"],
                    recovery_actions.c.action == step.action,
                    recovery_actions.c.arg.is_not_distinct_from(arg),
                    recovery_actions.c.created_at >= cooldown,
                    # An attempt that ran, or is queued to run, counts. One a person turned down,
                    # or that was cancelled with its incident, does not.
                    recovery_actions.c.status.in_(("pending", "claimed", "done", "failed")),
                )
            ).first()
            if recent:
                audit.append(conn, "recovery_step_skipped", {
                    "incident": inc["id"], "action": step.action, "reason": "cooldown",
                }, now)
                # Coming back inside the cooldown means the last attempt did not hold.
                self._escalate(conn, inc, f"{step.action} ran recently and the problem returned.", now)
                continue
            reason = None
            if not step.auto:
                reason = "This step changes data, stops a program or cuts network access, so an administrator approves it."
            elif critical and step.action not in self.policy.critical_auto_actions:
                reason = "This is a CRITICAL incident, so every step except evidence, backup and quarantine waits for an administrator."
            status = "awaiting_approval" if reason else "pending"
            params = {"before": inc["noticed_at"].isoformat(), "incident": inc["id"]}
            if step.action == "restore_files":
                params["files"] = None   # The node restores every protected file that differs from its known-good copy.
                params["incident_files"] = inc["attrs"].get("files", [])[:200]
            if step.action == "backup_snapshot":
                params["reason"] = f"incident {inc['id']}: {inc['title']}"[:120]
            # Waiting for a person must not let the action expire before they can look.
            expires = now + (ttl if status == "pending" else timedelta(hours=12))
            action_id = conn.execute(recovery_actions.insert().values(
                incident_id=inc["id"], node_id=inc["node_id"], action=step.action, arg=arg,
                status=status, created_at=now, expires_at=expires, params=params, approval_reason=reason,
            ).returning(recovery_actions.c.id)).scalar_one()
            audit.append(conn, "recovery_queued", {
                "incident": inc["id"], "action_id": action_id, "action": step.action,
                "arg": arg, "status": status,
            }, now)
        if pb.escalate:
            self._escalate(conn, inc, "This type of incident always needs a person to review it.", now)

    def _progress(self, conn: sa.Connection, now: datetime) -> None:
        """Tell people about each finished step, and once more when an incident is fully recovered."""
        finished = conn.execute(sa.select(recovery_actions).where(
            recovery_actions.c.notified_at.is_(None),
            recovery_actions.c.status.in_(("done", "failed", "rejected", "expired")),
        ).order_by(recovery_actions.c.id).with_for_update(skip_locked=True)).mappings().all()
        touched = set()
        for a in finished:
            touched.add(a["incident_id"])
            conn.execute(recovery_actions.update().where(recovery_actions.c.id == a["id"]).values(notified_at=now))
            inc = conn.execute(sa.select(incidents).where(incidents.c.id == a["incident_id"])).mappings().first()
            if inc is None:
                continue
            name = ACTION_NAMES.get(a["action"], a["action"]) + (f" {a['arg']}" if a["arg"] else "")
            if a["status"] == "done":
                state = "simulated" if a["dry_run"] else ("verified" if a["verified"] else "done")
                if self.policy.alerts.recovery_updates:
                    self._notify(conn, inc["id"], f"Recovery step {state}: {name} on {inc['node_id']}",
                                 f"{name} finished for incident {inc['id']} ({inc['title']}).\n"
                                 f"{a['verification'] or ''}", severity="LOW", kind="recovery", now=now)
            elif a["status"] == "failed":
                score, severity = raise_risk(inc["risk_score"] or 0, 15, self.policy)
                values = {"risk_score": score, "risk_factors": [*(inc["risk_factors"] or []),
                                                                f"Recovery step {a['action']} failed: +15"]}
                if RANK[severity] > RANK.get(inc["severity"], 0):
                    values["severity"] = severity
                conn.execute(incidents.update().where(incidents.c.id == inc["id"]).values(**values))
                self._notify(conn, inc["id"], f"Recovery FAILED: {name} on {inc['node_id']}",
                             f"{name} did not succeed for incident {inc['id']} ({inc['title']}).\n"
                             f"{a['verification'] or ''}\n{(a['output'] or '')[-600:]}",
                             severity=max(values.get("severity", inc["severity"]), "HIGH", key=lambda s: RANK.get(s, 0)),
                             kind="recovery", now=now)

        for incident_id in touched:
            inc = conn.execute(sa.select(incidents).where(incidents.c.id == incident_id)).mappings().first()
            if inc is None or inc["recovered_at"] is not None:
                continue
            steps = conn.execute(sa.select(recovery_actions).where(
                recovery_actions.c.incident_id == incident_id)).mappings().all()
            if any(s["status"] in {"pending", "claimed", "awaiting_approval"} for s in steps):
                continue
            done = [s for s in steps if s["status"] == "done"]
            if steps and len(done) == len(steps):
                simulated = [s for s in done if s["dry_run"]]
                outcome = ("Every recovery step finished and was verified." if not simulated else
                           f"Every recovery step finished. {len(simulated)} ran as a simulation, so they were not verified.")
                conn.execute(incidents.update().where(incidents.c.id == incident_id).values(
                    recovered_at=now, recovery_outcome=outcome))
                audit.append(conn, "incident_recovered", {"incident": incident_id, "outcome": outcome}, now)
                self._notify(conn, incident_id, f"Recovered: {inc['title']} on {inc['node_id']}", outcome,
                             severity=inc["severity"], kind="recovery", now=now)
            else:
                bad = [s for s in steps if s["status"] != "done"]
                outcome = ("Recovery incomplete: " + ", ".join(
                    f"{ACTION_NAMES.get(s['action'], s['action'])} {s['status']}" for s in bad) + ".")
                conn.execute(incidents.update().where(incidents.c.id == incident_id).values(recovery_outcome=outcome))
                audit.append(conn, "incident_not_recovered", {"incident": incident_id, "outcome": outcome}, now)

    def tick(self, now: datetime | None = None) -> None:
        now = now or datetime.now(timezone.utc)
        with self.engine.begin() as conn:
            # Severity triage: MEDIUM and above reach a playbook. LOW stays in the repository.
            todo = conn.execute(sa.select(incidents).where(
                incidents.c.status == "open", incidents.c.severity.in_(("MEDIUM", "HIGH", "CRITICAL")),
                incidents.c.playbook_at.is_(None),
            ).with_for_update(skip_locked=True)).mappings().all()
            for inc in todo:
                self._plan(conn, dict(inc), now)

            # A stale restart hours later could do harm, so unclaimed actions expire.
            expired = conn.execute(recovery_actions.update().where(
                recovery_actions.c.status.in_(("pending", "awaiting_approval")),
                recovery_actions.c.expires_at < now,
            ).values(status="expired", finished_at=now).returning(
                recovery_actions.c.id, recovery_actions.c.incident_id, recovery_actions.c.action,
            )).all()
            claimed_limit = now - timedelta(seconds=self.policy.recovery.action_ttl_s)
            lost = conn.execute(recovery_actions.update().where(
                recovery_actions.c.status == "claimed", recovery_actions.c.claimed_at < claimed_limit,
            ).values(status="failed", finished_at=now, output="The agent never reported a result").returning(
                recovery_actions.c.id, recovery_actions.c.incident_id, recovery_actions.c.action,
            )).all()
            failed = conn.execute(sa.select(recovery_actions).where(
                recovery_actions.c.status == "failed",
                recovery_actions.c.finished_at >= now - timedelta(minutes=10),
            )).mappings().all()

            for row in [*expired, *lost]:
                audit.append(conn, "recovery_not_completed", {
                    "action_id": row.id, "incident": row.incident_id, "action": row.action,
                }, now)
            problem_ids = {r.incident_id for r in [*expired, *lost]} | {r["incident_id"] for r in failed}
            if problem_ids:
                for inc in conn.execute(sa.select(incidents).where(incidents.c.id.in_(problem_ids))).mappings():
                    self._escalate(conn, dict(inc), "A recovery action failed or was never collected.", now)
            self._progress(conn, now)

    def send_notifications(self) -> int:
        sent = 0
        with self.engine.begin() as conn:
            rows = conn.execute(sa.select(notifications).where(
                notifications.c.status == "pending", notifications.c.attempts < 5,
                notifications.c.channel != "dashboard",
            ).order_by(notifications.c.id).limit(50).with_for_update(skip_locked=True)).mappings().all()
            for row in rows:
                try:
                    deliver(row["channel"], row["subject"], row["body"])
                    values = dict(status="sent", sent_at=datetime.now(timezone.utc), attempts=row["attempts"] + 1)
                    sent += 1
                except Exception as exc:
                    log.warning("Could not send %s notification: %s", row["channel"], exc)
                    attempts = row["attempts"] + 1
                    values = dict(attempts=attempts, last_error=str(exc)[:500],
                                  status="failed" if attempts >= 5 else "pending")
                conn.execute(notifications.update().where(notifications.c.id == row["id"]).values(**values))
        return sent


def _post_json(url: str, payload: dict) -> None:
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        if response.status >= 300:
            raise RuntimeError(f"Webhook returned {response.status}")


def deliver(channel: str, subject: str, body: str) -> None:
    if channel == "slack":
        _post_json(os.environ["SLACK_WEBHOOK_URL"], {"text": f"*{subject}*\n{body}"})
    elif channel == "sms":
        # A generic webhook, so any SMS gateway can be used without changing the code.
        _post_json(os.environ["SMS_WEBHOOK_URL"], {
            "to": os.environ.get("ALERT_SMS_TO", ""), "message": f"{subject}: {body}"[:320],
        })
    elif channel == "email":
        message = EmailMessage()
        message["Subject"] = f"[Disaster Sentinel] {subject}"
        message["From"] = os.environ.get("ALERT_EMAIL_FROM") or "sentinel@localhost"
        message["To"] = os.environ["ALERT_EMAIL_TO"]
        message.set_content(body)
        with smtplib.SMTP(os.environ["SMTP_HOST"], int(os.environ.get("SMTP_PORT", "587")), timeout=10) as smtp:
            if os.environ.get("SMTP_STARTTLS", "1") == "1":
                smtp.starttls(context=ssl.create_default_context())
            if os.environ.get("SMTP_USER"):
                smtp.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
            smtp.send_message(message)
    else:
        raise ValueError(f"Unknown channel {channel}")


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    worker = RecoveryEngine(get_engine())
    interval = float(os.environ.get("RECOVERY_INTERVAL_S", "3"))
    log.info("Recovery engine active")
    while True:
        try:
            worker.tick()
            worker.send_notifications()
        except Exception:
            log.exception("Recovery tick failed, retrying")
        time.sleep(interval)


if __name__ == "__main__":
    main()
