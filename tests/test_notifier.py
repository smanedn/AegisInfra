"""Unit tests for notifier/webhook.py."""

from unittest.mock import MagicMock, patch

from rich.console import Console

from models import AuditReport, Finding, Severity
from notifier.webhook import build_notification_payload, redact_webhook_url, send_notifications
from reporter.generator import build_json_payload


def _sample_report(sev: Severity = Severity.HIGH) -> tuple[AuditReport, dict[str, object]]:
    report = AuditReport(timestamp="2026-01-01 00:00:00 UTC", hostname="alert-host")
    report.add_finding(
        Finding(
            category="Network",
            target="127.0.0.1:21",
            title="FTP Exposed",
            description="Plaintext FTP",
            severity=sev,
            remediation="Use SFTP",
        )
    )
    payload = build_json_payload(report)
    return report, payload


def test_build_provider_payloads_and_url_redaction() -> None:
    assert redact_webhook_url("https://discord.com/api/webhooks/12345/secret-token") == (
        "https://discord.com/***REDACTED***"
    )
    report, payload = _sample_report(Severity.CRITICAL)

    for provider in ("discord", "slack", "ntfy", "generic"):
        body, headers = build_notification_payload(provider, report, payload)
        assert headers
        if provider == "ntfy":
            assert isinstance(body, str)
            assert "alert-host" in body
        else:
            assert isinstance(body, dict)


def test_send_notifications_threshold_dry_run_and_redacted_errors() -> None:
    low_report, low_payload = _sample_report(Severity.LOW)
    skipped = send_notifications(
        report=low_report,
        json_payload=low_payload,
        notify_cfg={"min_severity": "HIGH", "webhooks": [{"provider": "generic", "url": "https://x.test/hook"}]},
        dry_run=False,
        console=Console(quiet=True),
    )
    assert skipped == []

    high_report, high_payload = _sample_report(Severity.HIGH)
    secret_url = "https://hooks.slack.com/services/T000/B000/SUPERSECRET"
    dry_res = send_notifications(
        report=high_report,
        json_payload=high_payload,
        notify_cfg={"min_severity": "HIGH", "webhooks": [{"provider": "slack", "url": secret_url}]},
        dry_run=True,
        console=Console(quiet=True),
    )
    assert len(dry_res) == 1
    assert dry_res[0]["status"] == "DRY_RUN"
    assert "SUPERSECRET" not in dry_res[0]["url"]

    mock_resp = MagicMock()
    mock_resp.raise_for_status.side_effect = RuntimeError(f"Connection failed for {secret_url}")
    with patch("notifier.webhook.requests.post", return_value=mock_resp):
        err_res = send_notifications(
            report=high_report,
            json_payload=high_payload,
            notify_cfg={"min_severity": "HIGH", "webhooks": [{"provider": "slack", "url": secret_url}]},
            dry_run=False,
            console=Console(quiet=True),
        )
    assert len(err_res) == 1
    assert err_res[0]["status"] == "FAILED"
    assert "SUPERSECRET" not in err_res[0]["error"]
