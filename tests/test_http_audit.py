"""Unit tests for scanner/http_audit.py and HTTP header remediation."""

from pathlib import Path
from unittest.mock import MagicMock, patch

from rich.console import Console

from models import AuditReport, Severity
from remediator.fixer import run_remediation
from scanner.http_audit import run_http_audit


def test_http_audit_detects_missing_headers_cookies_and_exposed_env(tmp_path: Path) -> None:
    root_resp = MagicMock()
    root_resp.status_code = 200
    root_resp.headers = {
        "Server": "nginx/1.24.0",
        "X-Powered-By": "PHP/8.2",
        "Set-Cookie": "sessionid=abc123; Path=/",
    }
    root_resp.text = "<html>ok</html>"

    env_resp = MagicMock()
    env_resp.status_code = 200
    env_resp.headers = {}
    env_resp.text = "DB_PASS=supersecret\n"

    not_found = MagicMock()
    not_found.status_code = 404
    not_found.headers = {}
    not_found.text = "Not Found"

    def fake_get(url: str, **kwargs: object) -> MagicMock:
        if url.endswith("/.env"):
            return env_resp
        if url.endswith("/.git/HEAD") or url.endswith("/metrics"):
            return not_found
        return root_resp

    cfg = {
        "enabled": True,
        "urls": ["https://app.example.internal"],
        "timeout": 2.0,
        "verify_ssl": True,
        "check_sensitive_paths": True,
        "sensitive_paths": ["/.env", "/.git/HEAD", "/metrics"],
    }

    with patch("scanner.http_audit.requests.get", side_effect=fake_get):
        findings = run_http_audit(cfg, console=Console(quiet=True))

    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["HTTP-002"].severity == Severity.MEDIUM
    assert by_rule["HTTP-003"].severity == Severity.LOW
    assert by_rule["HTTP-004"].severity == Severity.LOW
    assert by_rule["HTTP-005"].severity == Severity.LOW
    assert by_rule["HTTP-006"].severity == Severity.INFO
    assert by_rule["HTTP-007"].severity == Severity.MEDIUM
    assert by_rule["HTTP-008"].severity == Severity.CRITICAL

    report = AuditReport(timestamp="2026-01-01 00:00:00 UTC", hostname="web-host", findings=findings)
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
    snippet = out_dir / "aegis-security-headers.conf"
    assert snippet.exists()
    assert "Strict-Transport-Security" in snippet.read_text(encoding="utf-8")


def test_http_audit_detects_missing_https_redirect() -> None:
    http_resp = MagicMock()
    http_resp.status_code = 200
    http_resp.headers = {}
    http_resp.text = "plain"

    with patch("scanner.http_audit.requests.get", return_value=http_resp):
        findings = run_http_audit(
            {"enabled": True, "urls": ["http://plain.example.internal"]},
            console=Console(quiet=True),
        )

    assert len(findings) == 1
    assert findings[0].rule_id == "HTTP-001"
    assert findings[0].severity == Severity.MEDIUM
