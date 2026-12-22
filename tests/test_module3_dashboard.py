"""Module 3 checks that need no database or Docker: sign-in, page security, alert channels and drills.

Run these from Module 3's package on its own. The full flows are in test_system.py,
which needs all three packages and a throwaway PostgreSQL database.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinel.services import dashboard
from sentinel.services import recovery as recovery_mod

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def web():
    dashboard._failures.clear()
    return TestClient(dashboard.app)


def test_page_and_its_files_load_with_strict_security_rules(web):
    page = web.get("/")
    assert page.status_code == 200 and "default-src 'none'" in page.headers["content-security-policy"]
    assert web.get("/static/app.js").status_code == 200
    assert web.get("/static/style.css").status_code == 200


def test_data_needs_a_login(web):
    assert web.get("/api/overview").status_code == 401
    assert web.get("/api/reports").status_code == 401


def test_wrong_password_is_refused_then_locked_out(web):
    for _ in range(5):
        assert web.post("/api/login", json={"password": "nope"}).status_code == 401
    assert web.post("/api/login", json={"password": os.environ["OPERATOR_PASSWORD"]}).status_code == 429


def test_forged_session_is_refused(web):
    assert web.get("/api/overview", cookies={"sentinel_session": "abc.def"}).status_code == 401


def test_changes_need_the_csrf_header(web):
    assert web.post("/api/login", json={"password": os.environ["OPERATOR_PASSWORD"]}).status_code == 200
    assert web.post("/api/incidents/1/resolve").status_code == 403


def test_email_alert_is_built_correctly(monkeypatch):
    sent = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            sent["host"] = host

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self, context):
            sent["tls"] = True

        def send_message(self, message):
            sent["to"] = message["To"]
            sent["subject"] = message["Subject"]

    monkeypatch.setattr(recovery_mod.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setenv("SMTP_HOST", "smtp.example.org")
    monkeypatch.setenv("ALERT_EMAIL_TO", "team@example.org")
    recovery_mod.deliver("email", "Subject here", "Body")
    assert sent == {"host": "smtp.example.org", "tls": True, "to": "team@example.org", "subject": "[Disaster Sentinel] Subject here"}


def test_unknown_alert_channel_is_an_error():
    with pytest.raises(ValueError):
        recovery_mod.deliver("pigeon", "Subject", "Body")


def test_drill_script_lists_its_scenarios():
    out = subprocess.run([sys.executable, str(ROOT / "scripts" / "drill.py"), "--help"], capture_output=True, text=True)
    assert out.returncode == 0
    for scenario in ("breach", "brute_force", "noise", "outage"):
        assert scenario in out.stdout


def test_every_drill_line_is_recognised_by_the_detectors():
    """A drill whose lines match no signature would look like a working demo but raise nothing."""
    import importlib.util

    from sentinel.config import load_policy
    from sentinel.detection.signatures import SignatureMatcher

    spec = importlib.util.spec_from_file_location("drill", ROOT / "scripts" / "drill.py")
    drill = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(drill)
    pol = load_policy(ROOT / "config" / "config.json")
    matcher = SignatureMatcher(pol.signatures, pol.self_log_tags)
    expected = {"breach": "breach", "brute_force": "auth_failed", "outage": "failed", "noise": "failed"}
    assert set(drill.SCENARIOS) == set(expected)
    for scenario, lines in drill.SCENARIOS.items():
        for line in lines:
            assert expected[scenario] in [m.class_ for m in matcher.match(line)], line
