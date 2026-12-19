"""Webhook notification dispatchers for Discord, Slack, ntfy, and generic endpoints."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

import requests
from rich.console import Console

from models import AuditReport, Severity, __version__
from reporter.generator import count_unfixed_at_or_above


def redact_webhook_url(url: str) -> str:
    """Mask path and query tokens in webhook URLs for safe logging."""
    try:
        parts = urlsplit(url)
        if parts.scheme and parts.netloc:
            return f"{parts.scheme}://{parts.netloc}/***REDACTED***"
    except Exception:
        pass
    return "***REDACTED***"


def build_notification_payload(
    provider: str,
    report: AuditReport,
    json_payload: dict[str, Any],
) -> tuple[dict[str, Any] | str, dict[str, str]]:
    """Build provider-specific HTTP body and headers for a webhook alert."""
    score_obj = json_payload.get("score") or {}
    summary = json_payload.get("summary") or {}
    score_val = score_obj.get("current", 100)
    score_label = score_obj.get("label", "Unknown")
    total = int((json_payload.get("metadata") or {}).get("total_findings", len(report.findings)))

    headline = (
        f"AegisInfra v{__version__} Audit — {report.hostname} | "
        f"Score: {score_val}/100 ({score_label}) | Findings: {total}"
    )
    breakdown = (
        f"CRIT: {summary.get('CRITICAL', 0)} | "
        f"HIGH: {summary.get('HIGH', 0)} | "
        f"MED: {summary.get('MEDIUM', 0)} | "
        f"LOW: {summary.get('LOW', 0)} | "
        f"INFO: {summary.get('INFO', 0)}"
    )

    norm_provider = provider.strip().lower()
    if norm_provider == "discord":
        color = 0x22C55E if int(score_val) >= 75 else (0xEAB308 if int(score_val) >= 50 else 0xEF4444)
        return (
            {
                "content": headline,
                "embeds": [
                    {
                        "title": f"Security Posture: {score_val}/100 ({score_label})",
                        "description": breakdown,
                        "color": color,
                        "footer": {"text": f"Timestamp: {report.timestamp}"},
                    }
                ],
            },
            {"Content-Type": "application/json"},
        )

    if norm_provider == "slack":
        return (
            {
                "text": f"{headline}\n{breakdown}",
                "blocks": [
                    {
                        "type": "section",
                        "text": {"type": "mrkdwn", "text": f"*{headline}*\n`{breakdown}`"},
                    }
                ],
            },
            {"Content-Type": "application/json"},
        )

    if norm_provider == "ntfy":
        has_high = int(summary.get("CRITICAL", 0)) > 0 or int(summary.get("HIGH", 0)) > 0
        return (
            f"{headline}\n{breakdown}\nTimestamp: {report.timestamp}",
            {
                "Title": f"AegisInfra Audit: {report.hostname} ({score_val}/100)",
                "Priority": "high" if has_high else "default",
            },
        )

    return (
        {
            "tool": "AegisInfra",
            "version": __version__,
            "hostname": report.hostname,
            "timestamp": report.timestamp,
            "score": score_obj,
            "summary": summary,
            "total_findings": total,
        },
        {"Content-Type": "application/json"},
    )


def send_notifications(
    report: AuditReport,
    json_payload: dict[str, Any],
    notify_cfg: dict[str, Any],
    dry_run: bool = False,
    console: Console | None = None,
) -> list[dict[str, Any]]:
    """Dispatch webhook alerts when active findings meet or exceed min_severity."""
    out = console or Console()
    raw_min = str(notify_cfg.get("min_severity") or "HIGH").strip().upper()
    try:
        threshold = Severity(raw_min)
    except ValueError:
        out.print(f"[yellow]Warning: Invalid notifications.min_severity '{raw_min}'; defaulting to HIGH.[/yellow]")
        threshold = Severity.HIGH

    breaching = count_unfixed_at_or_above(report, threshold)
    if breaching == 0:
        out.print(f"[dim]Notifications skipped: no active findings >= {threshold.value}.[/dim]")
        return []

    webhooks = notify_cfg.get("webhooks") or []
    if not webhooks:
        out.print("[yellow]Warning: Notifications requested, but no webhooks are configured.[/yellow]")
        return []

    timeout = max(1.0, min(float(notify_cfg.get("timeout", 5.0)), 30.0))
    results: list[dict[str, Any]] = []

    for target in webhooks:
        provider = str(target.get("provider") or "generic").strip().lower()
        url = str(target.get("url") or "").strip()
        if not url:
            continue
        safe_url = redact_webhook_url(url)
        body, default_headers = build_notification_payload(provider, report, json_payload)
        custom_headers = {str(k): str(v) for k, v in (target.get("headers") or {}).items()}
        headers = {**default_headers, **custom_headers}

        if dry_run:
            out.print(f"[cyan][DRY-RUN NOTIFY][/cyan] {provider} -> {safe_url}")
            results.append(
                {
                    "provider": provider,
                    "url": safe_url,
                    "status": "DRY_RUN",
                    "payload": body,
                }
            )
            continue

        try:
            if isinstance(body, str):
                resp = requests.post(url, data=body.encode("utf-8"), headers=headers, timeout=timeout)
            else:
                resp = requests.post(url, json=body, headers=headers, timeout=timeout)
            resp.raise_for_status()
            out.print(f"[bold green]Notification sent:[/bold green] {provider} ({safe_url})")
            results.append({"provider": provider, "url": safe_url, "status": "SENT"})
        except Exception as exc:
            safe_err = str(exc).replace(url, safe_url)
            out.print(f"[yellow]Warning: Notification failed for {provider} ({safe_url}): {safe_err}[/yellow]")
            results.append({"provider": provider, "url": safe_url, "status": "FAILED", "error": safe_err})

    return results
