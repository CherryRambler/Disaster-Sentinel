"""Damage assessment, backup, restore, verification and the disaster simulations.

Everything runs against a temporary sandbox, so these tests change nothing outside tmp_path.
"""
import hashlib
import json
import os
import sqlite3
import tarfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient

from sentinel import db
from sentinel.agent.dataguard import DataGuard, entropy
from sentinel.correlation.risk import assess, band, raise_risk
from sentinel.detection.ml_anomaly import MLAnomalyDetector
from sentinel.services import dashboard, ingest
from sentinel.services.analytics import Analytics
from sentinel.services.recovery import RecoveryEngine

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = str(ROOT / "scripts" / "recovery.sh")
TOKEN = "node-token-for-tests"
HEADERS = {"Authorization": f"Bearer {TOKEN}"}


def now():
    return datetime.now(timezone.utc)


def agent_config(tmp_path, **over):
    sandbox = tmp_path / "sandbox"
    cfg = {
        "server": "http://testserver", "token": TOKEN, "spool_dir": str(tmp_path / "spool"),
        "state_dir": str(tmp_path / "state"), "recovery_script": SCRIPT, "log_files": [],
        "use_journal_if_no_files": False,
        "protected": [{"path": str(sandbox / "www"), "critical": True}, {"path": str(sandbox / "app"), "critical": True},
                      {"path": str(sandbox / "docs")}],
        "databases": [{"name": "inventory", "type": "sqlite", "path": str(sandbox / "db" / "inventory.db"), "critical": True}],
        "backup_dir": str(tmp_path / "backups" / "primary"), "offsite_dir": str(tmp_path / "backups" / "offsite"),
        "cache_dirs": [str(sandbox / "cache")], "keep_backups": 4,
        "services": [{"name": "sandbox-web", "type": "sandbox", "critical": True},
                     {"name": "sandbox-web-standby", "type": "sandbox"}],
        "urls": [{"name": "website", "endpoints": ["http://127.0.0.1:18090/", "http://127.0.0.1:18091/"],
                  "depends_on": "sandbox-web", "root": str(sandbox / "www"), "critical": True}],
        "network": [], "storage": [{"name": "sandbox", "path": str(sandbox), "quota_mb": 5}],
        "sandbox": {"dir": str(sandbox), "web_port": 18090, "standby_port": 18091, "quota_mb": 5},
        "allow_simulations": True, "allow_stop_process": True, "allow_isolate": True,
        "allowed_actions": ["preserve_evidence", "backup_snapshot", "clear_cache", "restart_service", "isolate_ip",
                            "restore_files", "restore_database", "quarantine_files", "switch_server",
                            "isolate_host", "stop_process", "verify_backups", "accept_baseline"],
        "backup_every_s": 3600, "verify_every_s": 3600, **over,
    }
    return cfg


@pytest.fixture()
def agent(tmp_path):
    from sentinel.agent.daemon import Agent

    a = Agent(agent_config(tmp_path))
    a.startup()
    yield a
    a.sandbox.stop_all()


def sandbox_path(agent, rel):
    return agent.sandbox.root / rel


# Data protection on the node ---------------------------------------------------------------

def test_first_start_creates_sandbox_baseline_and_a_backup_in_two_places(agent):
    rows = agent.guard.catalog_rows()
    assert {r["location"] for r in rows} == {"primary", "offsite"}
    assert all(r["clean"] and r["verify_ok"] for r in rows)
    assert len(agent.guard.baseline()["files"]) == 12
    archive = Path(rows[0]["path"])
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == rows[0]["sha256"]
    with tarfile.open(archive) as tar:
        names = tar.getnames()
    assert "__sentinel__/manifest.json" in names and "__sentinel__/db/inventory.sqlite" in names


def test_deleted_file_is_restored_from_the_latest_clean_backup_and_verified(agent):
    target = sandbox_path(agent, "www/index.html")
    original = target.read_bytes()
    agent.sandbox.simulate("file_deletion")
    assert not target.exists()
    outcome = agent.guard.restore_files(None, now())
    assert outcome.verified and outcome.exit_code == 0
    assert target.read_bytes() == original
    assert "2 of 2 files restored and verified" in outcome.output


def test_corrupted_file_is_kept_as_evidence_then_restored(agent):
    target = sandbox_path(agent, "app/settings.conf")
    original = target.read_bytes()
    agent.sandbox.simulate("file_corruption")
    states = {s["path"]: s["status"] for s in agent.guard.file_states()}
    assert states[str(target)] == "corrupted"
    outcome = agent.guard.restore_files(None, now())
    assert outcome.verified and target.read_bytes() == original
    kept = list((agent.state_dir / "quarantine").rglob("settings.conf"))
    assert kept and b"damaged block" in kept[0].read_bytes()


def test_damaged_primary_backup_falls_back_to_the_separate_copy(agent):
    primary = Path(next(r for r in agent.guard.catalog_rows() if r["location"] == "primary")["path"])
    primary.write_bytes(b"tampered")
    assert not agent.guard.verify_backups().verified
    agent.sandbox.simulate("file_deletion")
    outcome = agent.guard.restore_files(None, now())
    assert outcome.verified and "separate storage" in outcome.output


def test_no_valid_backup_means_an_honest_failure(agent):
    for row in agent.guard.catalog_rows():
        Path(row["path"]).unlink()
    agent.sandbox.simulate("file_deletion")
    outcome = agent.guard.restore_files(None, now())
    assert outcome.verified is False and outcome.exit_code == 1
    assert "cannot be restored from backups" in outcome.output
    assert set(outcome.details["failed"]) == {str(sandbox_path(agent, "www/index.html")),
                                             str(sandbox_path(agent, "app/config.ini"))}


def test_backups_taken_after_an_attack_are_never_used(agent):
    agent.sandbox.simulate("ransomware")
    infected = agent.guard.create_backup("scheduled")
    assert infected.details["clean"] is False
    assert agent.guard.ransomware_indicators()["alert"]
    agent.guard.quarantine_suspicious()
    outcome = agent.guard.restore_files(None, now())
    assert outcome.verified
    assert not agent.guard.ransomware_indicators()["alert"]
    assert all(s["status"] == "ok" for s in agent.guard.file_states())


def test_rotation_always_keeps_the_newest_clean_backup(agent):
    agent.sandbox.simulate("ransomware")
    for _ in range(5):
        agent.guard.create_backup("scheduled")
    items = agent.guard.catalog()
    assert len(items) == 4
    assert any(b["clean"] for b in items)


def test_damaged_database_is_restored_and_checked(agent):
    agent.sandbox.simulate("database_failure")
    db_cfg = agent.guard.databases[0]
    assert agent.guard.database_state(db_cfg)["status"] == "corrupted"
    outcome = agent.guard.restore_database("inventory", now())
    assert outcome.verified, outcome.output
    conn = sqlite3.connect(db_cfg["path"])
    assert conn.execute("SELECT count(*) FROM items").fetchone()[0] == 5


def test_entropy_tells_text_from_encrypted_data():
    assert entropy(b"plain text " * 100) < 5
    assert entropy(os.urandom(4096)) > 7.5


def test_storage_over_quota_is_cleared_and_verified(agent):
    agent.sandbox.simulate("high_disk")
    over = [r for r in agent.checker.storage_checks() if r["status"] == "degraded"]
    assert over
    result = agent.run_action({"action": "clear_cache", "arg": None})
    assert result["verified"] is True and result["dry_run"] is False


def test_sandbox_service_crash_restart_and_failover(agent):
    agent.run_checks()
    web = {r["name"]: r for r in agent.resources if r["kind"] in {"service", "url"}}
    assert web["sandbox-web"]["status"] == "ok" and web["website"]["status"] == "ok"
    agent.sandbox.simulate("service_failure")
    time.sleep(0.3)
    agent.run_checks()
    web = {r["name"]: r for r in agent.resources if r["kind"] in {"service", "url"}}
    assert web["sandbox-web"]["status"] == "down" and web["website"]["status"] == "down"
    switched = agent.run_action({"action": "switch_server", "arg": "website"})
    assert switched["verified"] and switched["details"]["to"].endswith(":18091/")
    restarted = agent.run_action({"action": "restart_service", "arg": "sandbox-web"})
    assert restarted["verified"] and restarted["dry_run"] is False


def test_suspicious_process_is_found_and_stopped_only_on_request(agent):
    agent.sandbox.simulate("suspicious_process")
    time.sleep(0.5)
    flagged = [r for r in agent.checker.process_checks() if r["status"] == "suspicious"]
    assert flagged and "stratum" in flagged[0]["detail"]["reason"]
    pid = str(flagged[0]["detail"]["pid"])
    result = agent.run_action({"action": "stop_process", "arg": pid})
    assert result["verified"] is True
    # The agent re-checks right after an action, so the cleared status is already in its report.
    cleared = [r for r in agent.resources if r["name"] == flagged[0]["name"]]
    assert cleared and cleared[0]["status"] == "ok"


def test_node_refuses_to_stop_processes_it_does_not_own_or_must_keep(agent):
    assert agent.check_action("stop_process", "1") == "That process is protected"
    assert agent.check_action("stop_process", "abc") == "Invalid process ID"
    assert "standby" in agent.check_action("switch_server", "unknown-site")


def test_simulations_stay_inside_the_sandbox(agent, tmp_path):
    with pytest.raises(PermissionError):
        agent.sandbox.inside(tmp_path / "outside.txt")
    with pytest.raises(ValueError):
        agent.sandbox.simulate("rm -rf /")


# Risk and machine learning -----------------------------------------------------------------

def test_risk_score_and_four_severity_levels(pol):
    assert band(10, pol) == "LOW" and band(30, pol) == "MEDIUM" and band(60, pol) == "HIGH" and band(80, pol) == "CRITICAL"
    ransom = assess("ransomware", True, {"affected": 7, "critical": True}, pol)
    assert (ransom.family, ransom.severity) == ("man_made", "CRITICAL") and ransom.risk == 100
    deletion = assess("data_loss", True, {"affected": 2}, pol)
    assert (deletion.family, deletion.severity, deletion.risk) == ("man_made", "MEDIUM", 38)
    quake = assess("hazard_watch", True, {}, pol, hazard_severity="severe")
    assert (quake.family, quake.severity) == ("natural", "HIGH")
    minor = assess("isolated_signal", False, {}, pol)
    assert minor.severity == "LOW" and minor.risk < 25
    assert raise_risk(40, 15, pol) == (55, "HIGH")


def test_ml_model_flags_an_unusual_combination(pol):
    detector = MLAnomalyDetector(pol.anomaly_ml)
    t = now()
    rows = [{"cpu": 20 + i % 5, "mem": 40 + i % 3, "disk": 50, "load1": 0.5, "procs": 200 + i % 4} for i in range(200)]
    detector.seed("n1", rows)
    found = None
    for i in range(5):
        found = found or detector.observe("n1", t + timedelta(seconds=i), {"cpu": 22, "mem": 41, "disk": 50,
                                                                           "load1": 0.5, "procs": 900})
    assert found and found.feature == "procs" and "process count" in found.explanation


# Through the server ---------------------------------------------------------------------------

@pytest.fixture()
def node(engine):
    with engine.begin() as conn:
        conn.execute(db.nodes.insert().values(
            id="chennai-1", token_hash=hashlib.sha256(TOKEN.encode()).hexdigest(),
            lat=13.08, lon=80.27, region="Chennai", last_seen=now(),
        ))
    return "chennai-1"


def push(client, agent):
    import uuid

    agent.run_checks()
    batch = {"batch_id": str(uuid.uuid4()), "sent_at": now().isoformat(), "status": agent.status(),
             "metrics": [], "logs": [], "resources": agent.resources, "backups": agent.guard.catalog_rows()}
    reply = client.post("/v1/telemetry", headers=HEADERS, json=batch)
    assert reply.status_code == 200, reply.text


def cycle(client, agent, engine, pol, approve=False):
    """One round trip: report, analyse, plan, let the node run what it may, report again."""
    push(client, agent)
    Analytics(engine, pol).tick()
    recovery = RecoveryEngine(engine, pol)
    recovery.tick()
    if approve:
        with engine.begin() as conn:
            conn.execute(db.recovery_actions.update().where(
                db.recovery_actions.c.status == "awaiting_approval").values(status="pending"))
    claimed = client.post("/v1/actions/claim", headers=HEADERS).json()
    for item in claimed["actions"]:
        result = agent.run_action(item)
        client.post(f"/v1/actions/{item['id']}/result", headers=HEADERS, json=result)
    push(client, agent)
    worker = Analytics(engine, pol)
    worker.tick()
    recovery.tick()
    worker.tick()
    return claimed


def incident(engine, category):
    with engine.connect() as conn:
        return conn.execute(sa.select(db.incidents).where(db.incidents.c.category == category)
                            .order_by(db.incidents.c.id.desc())).mappings().first()


def steps(engine, incident_id):
    with engine.connect() as conn:
        return conn.execute(sa.select(db.recovery_actions).where(db.recovery_actions.c.incident_id == incident_id)
                            .order_by(db.recovery_actions.c.id)).mappings().all()


def test_deletion_flows_from_detection_to_verified_recovery(engine, node, agent, pol):
    client = TestClient(ingest.app)
    push(client, agent)
    agent.sandbox.simulate("file_deletion")
    cycle(client, agent, engine, pol)
    inc = incident(engine, "data_loss")
    # Two critical website files and the website itself: 35 + 6 for three resources + 10 for critical.
    assert (inc["family"], inc["severity"], inc["risk_score"]) == ("man_made", "HIGH", 51)
    actions = steps(engine, inc["id"])
    assert [(a["action"], a["status"], a["verified"]) for a in actions] == [("restore_files", "done", True)]
    assert inc["status"] == "resolved" and inc["recovered_at"] is not None
    assert sandbox_path(agent, "www/index.html").exists()
    with engine.connect() as conn:
        kinds = [r.kind for r in conn.execute(sa.select(db.notifications.c.kind))]
        history = conn.execute(sa.select(db.resource_events).where(
            db.resource_events.c.name == str(sandbox_path(agent, "www/index.html")))).mappings().all()
    assert "incident" in kinds and "recovery" in kinds
    assert [h["status"] for h in history][-2:] == ["missing", "ok"]


def test_ransomware_is_critical_and_waits_for_approval_before_restoring(engine, node, agent, pol):
    client = TestClient(ingest.app)
    push(client, agent)
    agent.sandbox.simulate("ransomware")
    cycle(client, agent, engine, pol)
    inc = incident(engine, "ransomware")
    assert inc["severity"] == "CRITICAL" and inc["family"] == "man_made" and inc["certin_type"]
    first = {a["action"]: a["status"] for a in steps(engine, inc["id"])}
    assert first == {"preserve_evidence": "done", "quarantine_files": "done",
                     "isolate_host": "awaiting_approval", "restore_files": "awaiting_approval"}
    cycle(client, agent, engine, pol, approve=True)
    final = {a["action"]: (a["status"], a["dry_run"]) for a in steps(engine, inc["id"])}
    assert final["restore_files"] == ("done", False)
    assert final["isolate_host"] == ("done", True), "Network isolation stays a simulation by default"
    inc = incident(engine, "ransomware")
    assert inc["recovered_at"] is not None and inc["status"] == "open", "A person closes an attack"
    assert all(s["status"] == "ok" for s in agent.guard.file_states())


def test_service_crash_switches_the_site_then_restarts(engine, node, agent, pol):
    client = TestClient(ingest.app)
    push(client, agent)
    agent.sandbox.simulate("service_failure")
    time.sleep(0.3)
    cycle(client, agent, engine, pol)
    inc = incident(engine, "service_failure")
    assert [(a["action"], a["arg"], a["verified"]) for a in steps(engine, inc["id"])] == [
        ("switch_server", "website", True), ("restart_service", "sandbox-web", True)]
    assert incident(engine, "service_failure")["status"] == "resolved"


def test_database_restore_needs_approval(engine, node, agent, pol):
    client = TestClient(ingest.app)
    push(client, agent)
    agent.sandbox.simulate("database_failure")
    cycle(client, agent, engine, pol)
    inc = incident(engine, "database_failure")
    assert inc["severity"] == "HIGH"
    assert [a["status"] for a in steps(engine, inc["id"])] == ["awaiting_approval"]
    cycle(client, agent, engine, pol, approve=True)
    assert steps(engine, inc["id"])[0]["verified"] is True
    assert incident(engine, "database_failure")["status"] == "resolved"


def test_failed_recovery_raises_risk_and_alerts(engine, node, agent, pol):
    client = TestClient(ingest.app)
    push(client, agent)
    for row in agent.guard.catalog_rows():
        Path(row["path"]).unlink()
    agent.sandbox.simulate("file_deletion")
    cycle(client, agent, engine, pol)
    inc = incident(engine, "data_loss")
    assert steps(engine, inc["id"])[0]["status"] == "failed"
    assert inc["risk_score"] >= 53 and inc["severity"] == "HIGH"
    assert inc["escalated_at"] is not None and inc["status"] == "open"
    with engine.connect() as conn:
        subjects = [r.subject for r in conn.execute(sa.select(db.notifications.c.subject))]
    assert any(s.startswith("Recovery FAILED") for s in subjects)


# Dashboard ------------------------------------------------------------------------------------

@pytest.fixture()
def web(engine, monkeypatch):
    client = TestClient(dashboard.app)
    assert client.post("/api/login", json={"password": "test-operator-password"}).status_code == 200
    client.headers.update({"X-Requested-With": "sentinel"})
    return client


def test_dashboard_history_acknowledge_report_and_alerts(web, engine, node, agent, pol):
    client = TestClient(ingest.app)
    push(client, agent)
    agent.sandbox.simulate("file_deletion")
    cycle(client, agent, engine, pol)
    inc = incident(engine, "data_loss")
    overview = web.get("/api/overview").json()
    assert overview["health"]["file"]["total"] == 12 and overview["health"]["backup"]["clean"]
    history = web.get("/api/incidents?family=man_made&q=deleted").json()
    assert [i["id"] for i in history["incidents"]] == [inc["id"]]
    assert history["incidents"][0]["progress"] == {"done": 1, "total": 1, "ok": 1}
    assert web.post(f"/api/incidents/{inc['id']}/acknowledge").status_code == 200
    assert web.post(f"/api/incidents/{inc['id']}/acknowledge").status_code == 409
    report = web.get(f"/api/incidents/{inc['id']}/recovery-report").json()
    assert report["steps"][0]["verified"] is True and report["incident"]["acknowledged_by"] == "operator"
    text = web.get(f"/api/incidents/{inc['id']}/recovery-report?format=txt").text
    assert "VERIFIED" in text and "Every recovery step finished and was verified." in text
    alerts = web.get("/api/notifications").json()
    assert alerts["notifications"] and alerts["unread"] == 0
    resources = web.get("/api/resources").json()
    assert {b["location"] for b in resources["backups"]} == {"primary", "offsite"}
    assert any(e["status"] == "missing" for e in resources["events"])
    assert web.get("/api/recovery").json()["stats"]["verified"] == 1


def test_dashboard_requests_simulations_and_tasks(web, engine, node, agent, pol):
    client = TestClient(ingest.app)
    assert web.post("/api/simulations", json={"node": node, "scenario": "file_deletion"}).status_code == 409
    push(client, agent)
    assert web.post("/api/simulations", json={"node": node, "scenario": "nonsense"}).status_code == 422
    assert web.post("/api/simulations", json={"node": node, "scenario": "file_corruption"}).status_code == 200
    quake = web.post("/api/simulations", json={"node": node, "scenario": "natural_disaster"})
    assert quake.status_code == 200
    assert web.post(f"/api/nodes/{node}/tasks", json={"action": "verify_backups"}).status_code == 200
    assert web.post(f"/api/nodes/{node}/tasks", json={"action": "restart_service"}).status_code == 422
    claimed = client.post("/v1/actions/claim", headers=HEADERS).json()
    assert [s["scenario"] for s in claimed["simulations"]] == ["file_corruption"]
    assert [a["action"] for a in claimed["actions"]] == ["verify_backups"]
    sim = claimed["simulations"][0]
    client.post(f"/v1/simulations/{sim['id']}/result", headers=HEADERS, json=agent.run_simulation(sim))
    runs = {r["scenario"]: r["status"] for r in web.get("/api/simulations").json()["runs"]}
    assert runs == {"file_corruption": "done", "natural_disaster": "done"}
    Analytics(engine, pol).tick()
    watch = incident(engine, "hazard_watch")
    assert (watch["family"], watch["severity"]) == ("natural", "HIGH")


def test_migrate_adds_new_columns_to_an_older_database(engine):
    with engine.begin() as conn:
        conn.execute(sa.text("ALTER TABLE incidents DROP COLUMN risk_score"))
        conn.execute(sa.text("ALTER TABLE recovery_actions DROP COLUMN verified"))
        conn.execute(sa.text("DROP TABLE backups"))
    db.migrate(engine)
    with engine.connect() as conn:
        cols = {c["name"] for c in sa.inspect(conn).get_columns("incidents")}
        assert "risk_score" in cols
        assert sa.inspect(conn).has_table("backups")
