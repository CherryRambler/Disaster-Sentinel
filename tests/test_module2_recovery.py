"""Module 2 checks that need no database or Docker: recovery.sh and the agent's own refusals.

Run these from Module 2's package on its own. The full flows are in test_system.py,
which needs all three packages and a throwaway PostgreSQL database.
"""
import os
import subprocess
from pathlib import Path

import pytest

from sentinel.services.recovery import valid_arg

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = str(ROOT / "scripts" / "recovery.sh")


def rec(tmp_path, *args, **env):
    full = {"PATH": os.environ["PATH"], "SENTINEL_RECOVERY_TEST_ROOT": str(tmp_path), **env}
    return subprocess.run([SCRIPT, *args], capture_output=True, text=True, env=full)


def make_agent(tmp_path, **over):
    from sentinel.agent.daemon import Agent

    return Agent({
        "server": "http://testserver", "token": "test-token", "spool_dir": str(tmp_path / "spool"),
        "recovery_script": SCRIPT, "log_files": [], "use_journal_if_no_files": False,
        "allowed_services": ["nginx"], "allow_isolate": True, **over,
    })


@pytest.mark.parametrize("action,arg,ok", [
    ("restart_service", "nginx", True),
    ("restart_service", "nginx; reboot", False),
    ("restart_service", None, False),
    ("isolate_ip", "203.0.113.9", True),
    ("isolate_ip", "not-an-ip", False),
    ("preserve_evidence", None, True),
    ("preserve_evidence", "/etc", False),
])
def test_server_checks_the_target_before_queueing(action, arg, ok):
    assert valid_arg(action, arg) is ok


@pytest.mark.parametrize("args", [
    ("--enforce", "restart_service", "x;reboot"),
    ("--enforce", "restart_service", "sshd"),
    ("--enforce", "isolate_ip", "1.2.3.4; reboot"),
    ("--enforce", "preserve_evidence", "/etc/shadow"),
    ("--enforce", "unknown"),
])
def test_script_rejects_bad_input(tmp_path, args):
    assert rec(tmp_path, *args).returncode != 0


def test_script_defaults_to_dry_run(tmp_path):
    out = rec(tmp_path, "restart_service", "nginx")
    assert out.returncode == 0 and "DRY RUN" in out.stdout


def test_evidence_archive_has_a_valid_checksum(tmp_path):
    log_file = tmp_path / "syslog"
    log_file.write_text("line\n")
    out = rec(tmp_path, "--enforce", "preserve_evidence", SENTINEL_TEST_LOG_PATHS=str(log_file))
    assert out.returncode == 0, out.stderr
    archive = next((tmp_path / "evidence").glob("*.tar.gz"))
    assert subprocess.run(["sha256sum", "-c", f"{archive}.sha256"], capture_output=True).returncode == 0


def test_backup_contains_the_file_and_has_a_valid_checksum(tmp_path):
    source = tmp_path / "important"
    source.mkdir()
    (source / "file").write_text("data")
    out = rec(tmp_path, "--enforce", "backup_snapshot", SENTINEL_TEST_BACKUP_PATHS=str(source))
    assert out.returncode == 0, out.stderr
    archive = next((tmp_path / "backups").glob("backup-*.tar.gz"))
    listing = subprocess.run(["tar", "-tzf", str(archive)], capture_output=True, text=True).stdout
    assert "important/file" in listing
    assert subprocess.run(["sha256sum", "-c", f"{archive}.sha256"], capture_output=True).returncode == 0


def test_backup_with_nothing_configured_fails_clearly(tmp_path):
    out = rec(tmp_path, "--enforce", "backup_snapshot")
    assert out.returncode == 78 and "BACKUP_PATHS" in out.stderr


@pytest.mark.parametrize("action,arg,why", [
    ("rm_everything", None, "allowed_actions"),
    ("restart_service", "postgres", "allowed_services"),
    ("isolate_ip", "192.168.1.10", "protected"),
])
def test_agent_refuses_what_its_policy_forbids(tmp_path, action, arg, why):
    outcome = make_agent(tmp_path).run_action({"action": action, "arg": arg})
    assert outcome["exit_code"] == 126 and why in outcome["output"]


def test_agent_stays_in_simulation_by_default(tmp_path):
    outcome = make_agent(tmp_path).run_action({"action": "isolate_ip", "arg": "203.0.113.9"})
    assert outcome["dry_run"] is True and "DRY RUN" in outcome["output"]
