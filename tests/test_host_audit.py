"""Unit tests for scanner/host_audit.py and SSH hardening remediation."""

from pathlib import Path

from rich.console import Console

from models import AuditReport, Severity
from remediator.fixer import run_remediation
from scanner.host_audit import _parse_sshd_config, run_host_audit


def test_host_audit_parses_sshd_config_with_includes_and_first_match_wins(tmp_path: Path) -> None:
    conf_d = tmp_path / "sshd_config.d"
    conf_d.mkdir()
    (conf_d / "10-override.conf").write_text(
        "PermitRootLogin no\nPasswordAuthentication yes\n",
        encoding="utf-8",
    )
    main_cfg = tmp_path / "sshd_config"
    main_cfg.write_text(
        f"Include {conf_d}/*.conf\n"
        "PermitEmptyPasswords yes\n"
        "PermitRootLogin yes\n"
        "X11Forwarding yes\n"
        "MaxAuthTries 8\n",
        encoding="utf-8",
    )

    directives = _parse_sshd_config(main_cfg)
    assert directives["permitrootlogin"] == "no"
    assert directives["permitemptypasswords"] == "yes"

    findings = run_host_audit(
        {
            "enabled": True,
            "sshd_config_path": str(main_cfg),
            "check_permissions": False,
            "check_firewall": False,
        },
        console=Console(quiet=True),
    )
    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["HOST-001"].severity == Severity.CRITICAL
    assert by_rule["HOST-003"].severity == Severity.MEDIUM
    assert by_rule["HOST-004"].severity == Severity.LOW
    assert by_rule["HOST-005"].severity == Severity.LOW
    assert "HOST-002" not in by_rule

    report = AuditReport(timestamp="2026-01-01 00:00:00 UTC", hostname="ssh-host", findings=findings)
    out_dir = tmp_path / "out"
    logs = run_remediation(
        report=report,
        config={"general": {"output_dir": str(out_dir)}},
        output_dir=out_dir,
        dry_run=False,
        auto_approve=True,
        console=Console(quiet=True),
    )
    assert len(logs) == 1
    assert logs[0].status == "APPLIED"
    dropin = out_dir / "99-aegis-ssh-hardening.conf"
    assert dropin.exists()
    assert "PermitRootLogin no" in dropin.read_text(encoding="utf-8")
