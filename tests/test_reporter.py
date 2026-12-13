"""Unit tests for reporter/generator.py and reporter/template.html."""

import json
from pathlib import Path

from rich.console import Console

from models import AuditReport, Finding, RemediationLog, Severity
from reporter.generator import count_unfixed_at_or_above, generate_json_report, generate_report


def test_generate_report_renders_and_escapes_xss(tmp_path: Path) -> None:
    report = AuditReport(timestamp="2026-01-01 00:00:00 UTC", hostname="test-host")
    xss_payload = "<script>alert('xss')</script>"
    report.add_finding(
        Finding(
            category="Network",
            target=f"127.0.0.1:80 ({xss_payload})",
            title="XSS Banner Test",
            description=f"Banner returned {xss_payload}",
            severity=Severity.MEDIUM,
            remediation="Use HTTPS",
        )
    )

    html_path, pdf_path = generate_report(
        report=report,
        output_dir=tmp_path,
        generate_pdf=False,
        console=Console(quiet=True),
    )

    assert pdf_path is None
    assert html_path.exists()
    content = html_path.read_text(encoding="utf-8")

    assert "test-host" in content
    assert xss_payload not in content
    assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in content


def test_generate_json_report_schema_and_policy_count(tmp_path: Path) -> None:
    report = AuditReport(timestamp="2026-01-01 00:00:00 UTC", hostname="json-host")
    report.add_finding(
        Finding(
            category="Docker",
            target="web-app",
            title="Wildcard Port",
            description="Exposed 0.0.0.0:8080->80/tcp",
            severity=Severity.HIGH,
            remediation="Bind to 127.0.0.1",
            fix_id="docker.wildcard_port",
        )
    )
    report.add_finding(
        Finding(
            category="Network",
            target="127.0.0.1:80",
            title="HTTP Open",
            description="Plain HTTP",
            severity=Severity.MEDIUM,
            remediation="Use HTTPS",
        )
    )
    report.remediations.append(
        RemediationLog(
            timestamp="2026-01-01 00:01:00 UTC",
            target="Docker Compose",
            action="Generate hardened Compose override at 'override.yml' for services: web-app",
            status="APPLIED",
        )
    )

    assert count_unfixed_at_or_above(report, Severity.HIGH) == 0
    assert count_unfixed_at_or_above(report, Severity.MEDIUM) == 1

    json_path = generate_json_report(report=report, output_dir=tmp_path, stamp="20260101_000000")
    assert json_path.name == "aegis_report_20260101_000000.json"

    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["schema_version"] == "1.0"
    assert data["tool"]["name"] == "AegisInfra"
    assert data["metadata"]["hostname"] == "json-host"
    assert data["metadata"]["total_findings"] == 2
    assert data["score"]["has_applied_fixes"] is True
    assert data["score"]["before_remediation"] < data["score"]["current"]
    assert data["fix_summary"] == {"FIXED": 1, "FIX AVAILABLE": 0, "MANUAL REVIEW": 1}
    assert data["findings"][0]["fix_status"] == "FIXED"
    assert data["findings"][1]["fix_status"] == "MANUAL REVIEW"
    assert len(data["remediations"]) == 1
