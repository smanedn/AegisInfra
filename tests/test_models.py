"""Unit tests for models.py."""

from datetime import date

from models import AuditReport, Finding, RemediationLog, Severity, apply_suppressions


def test_audit_report_summary_and_sorting() -> None:
    report = AuditReport(timestamp="2026-01-01 00:00:00 UTC", hostname="node-01")

    assert report.summary() == {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0,
    }

    report.add_finding(
        Finding(
            category="Network",
            target="127.0.0.1:22",
            title="SSH",
            description="SSH open",
            severity=Severity.INFO,
            remediation="Use keys",
        )
    )
    report.add_finding(
        Finding(
            category="Docker",
            target="app",
            title="Privileged",
            description="Privileged container",
            severity=Severity.CRITICAL,
            remediation="Remove --privileged",
        )
    )
    report.add_finding(
        Finding(
            category="Proxmox",
            target="lxc/100",
            title="Privileged LXC",
            description="unprivileged=0",
            severity=Severity.HIGH,
            remediation="Use unprivileged=1",
        )
    )
    report.add_finding(
        Finding(
            category="Network",
            target="127.0.0.1:80",
            title="HTTP",
            description="Plain HTTP",
            severity=Severity.MEDIUM,
            remediation="Use HTTPS",
        )
    )
    report.add_finding(
        Finding(
            category="Docker",
            target="app",
            title="Root user",
            description="Runs as root",
            severity=Severity.LOW,
            remediation="Set USER",
        )
    )

    assert report.summary() == {
        "CRITICAL": 1,
        "HIGH": 1,
        "MEDIUM": 1,
        "LOW": 1,
        "INFO": 1,
    }

    ordered_severities = [f.severity for f in report.sorted_findings()]
    assert ordered_severities == [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ]


def test_model_to_dict_serialization() -> None:
    finding = Finding(
        category="Docker",
        target="web",
        title="Privileged",
        description="Running privileged",
        severity=Severity.CRITICAL,
        remediation="Disable privileged",
        fix_id="docker.privileged",
        fix_description="Generate override",
    )
    rem = RemediationLog(
        timestamp="2026-01-01 00:00:00 UTC",
        target="Docker Compose",
        action="Generated override",
        status="APPLIED",
    )
    report = AuditReport(
        timestamp="2026-01-01 00:00:00 UTC",
        hostname="node-01",
        findings=[finding],
        remediations=[rem],
    )

    f_dict = finding.to_dict()
    assert f_dict["severity"] == "CRITICAL"
    assert f_dict["fix_id"] == "docker.privileged"

    r_dict = rem.to_dict()
    assert r_dict["status"] == "APPLIED"

    rep_dict = report.to_dict()
    assert rep_dict["hostname"] == "node-01"
    assert rep_dict["summary"]["CRITICAL"] == 1
    assert len(rep_dict["findings"]) == 1
    assert len(rep_dict["remediations"]) == 1


def test_apply_suppressions_handles_matching_expiration_and_validation() -> None:
    report = AuditReport(timestamp="2026-01-01 00:00:00 UTC", hostname="node-01")
    report.add_finding(
        Finding(
            category="Network",
            target="127.0.0.1:22",
            title="SSH Service Detected",
            description="Port 22 open",
            severity=Severity.INFO,
            remediation="Use keys",
        )
    )
    report.add_finding(
        Finding(
            category="Docker",
            target="legacy-ct",
            title="Privileged Mode",
            description="Privileged",
            severity=Severity.CRITICAL,
            remediation="Disable privileged",
            fix_id="docker.privileged",
        )
    )

    rules = [
        {
            "category": "Network",
            "target": "127.0.0.1:*",
            "title": "ssh service",
            "reason": "Expected management SSH",
            "expires": "2027-01-01",
        },
        {
            "category": "Docker",
            "fix_id": "docker.privileged",
            "reason": "Expired exception",
            "expires": "2025-01-01",
        },
        {
            "category": "Docker",
            "target": "anything",
        },
        {
            "reason": "No match fields",
        },
    ]

    count, warnings = apply_suppressions(report, rules, today=date(2026, 6, 1))
    assert count == 1
    assert len(warnings) == 3
    assert report.findings[0].suppressed is True
    assert report.findings[0].suppression_reason == "Expected management SSH"
    assert report.findings[1].suppressed is False
