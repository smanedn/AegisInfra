"""Unit tests for scanner/tls_audit.py."""

from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from rich.console import Console

from models import Severity
from scanner.tls_audit import _evaluate_tls_result, run_tls_audit


def _fmt_cert_time(dt: datetime) -> str:
    return dt.strftime("%b %d %H:%M:%S %Y GMT")


def test_tls_audit_detects_expired_deprecated_and_expiring_certs() -> None:
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)

    expired_res = {
        "host": "192.0.2.10",
        "port": 443,
        "protocol": "TLSv1.1",
        "cert": {"notAfter": _fmt_cert_time(now - timedelta(days=5))},
        "trusted": False,
        "verify_error": "certificate has expired",
    }
    findings = _evaluate_tls_result(expired_res, warn_days=30, critical_days=14, now=now)
    by_title = {f.title: f.severity for f in findings}
    assert by_title["Deprecated TLS Protocol Supported"] == Severity.HIGH
    assert by_title["Expired TLS Certificate"] == Severity.CRITICAL

    soon_res = {
        "host": "192.0.2.11",
        "port": 8443,
        "protocol": "TLSv1.3",
        "cert": {"notAfter": _fmt_cert_time(now + timedelta(days=10))},
        "trusted": True,
        "verify_error": "",
    }
    soon_findings = _evaluate_tls_result(soon_res, warn_days=30, critical_days=14, now=now)
    assert len(soon_findings) == 1
    assert soon_findings[0].severity == Severity.HIGH
    assert "10 Days Left" in soon_findings[0].title

    warn_res = {
        "host": "192.0.2.12",
        "port": 443,
        "protocol": "TLSv1.2",
        "cert": {"notAfter": _fmt_cert_time(now + timedelta(days=25))},
        "trusted": True,
        "verify_error": "",
    }
    warn_findings = _evaluate_tls_result(warn_res, warn_days=30, critical_days=14, now=now)
    assert len(warn_findings) == 1
    assert warn_findings[0].severity == Severity.MEDIUM


def test_tls_audit_handles_self_signed_and_healthy_endpoints() -> None:
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    self_signed = {
        "host": "127.0.0.1",
        "port": 8006,
        "protocol": "TLSv1.3",
        "cert": {"notAfter": _fmt_cert_time(now + timedelta(days=180))},
        "trusted": False,
        "verify_error": "self-signed certificate",
    }
    findings = _evaluate_tls_result(self_signed, warn_days=30, critical_days=14, now=now)
    assert len(findings) == 1
    assert findings[0].severity == Severity.LOW
    assert findings[0].title == "Untrusted or Self-Signed TLS Certificate"

    healthy = {
        "host": "127.0.0.1",
        "port": 443,
        "protocol": "TLSv1.3",
        "cert": {"notAfter": _fmt_cert_time(now + timedelta(days=180))},
        "trusted": True,
        "verify_error": "",
    }
    assert _evaluate_tls_result(healthy, warn_days=30, critical_days=14, now=now) == []


def test_run_tls_audit_disabled_and_unreachable() -> None:
    assert run_tls_audit({"enabled": False}, console=Console(quiet=True)) == []

    with patch("scanner.tls_audit._probe_tls", return_value=None):
        findings = run_tls_audit(
            {"enabled": True, "targets": ["127.0.0.1"], "ports": [443, "bad"], "timeout": 0.5},
            console=Console(quiet=True),
        )
    assert findings == []
