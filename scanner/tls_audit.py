"""TLS/SSL certificate and protocol posture auditor."""

from __future__ import annotations

import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from typing import Any

from rich.console import Console

from models import Finding, Severity
from scanner.network import _expand_targets

_DEPRECATED_PROTOCOLS = frozenset({"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"})
_DEFAULT_TLS_PORTS = (443, 8443, 8006, 2376)


def _parse_cert_expiry(cert: dict[str, Any]) -> datetime | None:
    """Parse X.509 certificate notAfter timestamp into UTC datetime."""
    not_after = cert.get("notAfter")
    if not not_after or not isinstance(not_after, str):
        return None
    try:
        ts = ssl.cert_time_to_seconds(not_after)
        return datetime.fromtimestamp(ts, tz=UTC)
    except (ValueError, OSError, TypeError):
        return None


def _probe_tls(host: str, port: int, timeout: float) -> dict[str, Any] | None:
    """Connect to host:port using TLS and return protocol, certificate, and trust status."""
    verified_ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            raw_sock.settimeout(timeout)
            with verified_ctx.wrap_socket(raw_sock, server_hostname=host) as ssock:
                return {
                    "host": host,
                    "port": port,
                    "protocol": ssock.version() or "",
                    "cert": ssock.getpeercert() or {},
                    "trusted": True,
                    "verify_error": "",
                }
    except ssl.SSLCertVerificationError as exc:
        verify_error = str(getattr(exc, "verify_message", None) or exc)
        unverified_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified_ctx.check_hostname = False
        unverified_ctx.verify_mode = ssl.CERT_NONE
        protocol = ""
        cert: dict[str, Any] = {}
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw_sock:
                raw_sock.settimeout(timeout)
                with unverified_ctx.wrap_socket(raw_sock, server_hostname=host) as ssock:
                    protocol = ssock.version() or ""
                    cert = ssock.getpeercert() or {}
        except (OSError, ssl.SSLError):
            pass
        return {
            "host": host,
            "port": port,
            "protocol": protocol,
            "cert": cert,
            "trusted": False,
            "verify_error": verify_error,
        }
    except (TimeoutError, OSError, ssl.SSLError):
        return None


def _evaluate_tls_result(
    result: dict[str, Any],
    warn_days: int,
    critical_days: int,
    now: datetime | None = None,
) -> list[Finding]:
    """Evaluate a probed TLS endpoint and return corresponding security findings."""
    findings: list[Finding] = []
    target = f"{result['host']}:{result['port']}"
    protocol = str(result.get("protocol") or "")
    cert = result.get("cert") or {}
    trusted = bool(result.get("trusted", True))
    verify_error = str(result.get("verify_error") or "")
    current_time = now or datetime.now(UTC)

    if protocol in _DEPRECATED_PROTOCOLS:
        findings.append(
            Finding(
                category="TLS",
                target=target,
                title="Deprecated TLS Protocol Supported",
                description=(
                    f"Endpoint {target} negotiated deprecated protocol '{protocol}', "
                    "which is vulnerable to known cryptographic downgrade and padding attacks."
                ),
                severity=Severity.HIGH,
                remediation="Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2 and TLS 1.3 only.",
            )
        )

    emitted_expiry = False
    expiry_dt = _parse_cert_expiry(cert)
    if expiry_dt is not None:
        days_left = (expiry_dt - current_time).days
        if days_left < 0:
            emitted_expiry = True
            findings.append(
                Finding(
                    category="TLS",
                    target=target,
                    title="Expired TLS Certificate",
                    description=(
                        f"The TLS certificate on {target} expired on "
                        f"{expiry_dt.strftime('%Y-%m-%d')} ({abs(days_left)} day(s) ago)."
                    ),
                    severity=Severity.CRITICAL,
                    remediation="Renew and deploy a valid TLS certificate immediately (e.g., via ACME/Let's Encrypt).",
                )
            )
        elif days_left <= critical_days:
            emitted_expiry = True
            findings.append(
                Finding(
                    category="TLS",
                    target=target,
                    title=f"TLS Certificate Expiring Soon ({days_left} Days Left)",
                    description=(
                        f"The TLS certificate on {target} expires on "
                        f"{expiry_dt.strftime('%Y-%m-%d')} (within the {critical_days}-day critical window)."
                    ),
                    severity=Severity.HIGH,
                    remediation="Renew the TLS certificate before expiration and verify automated renewal jobs.",
                )
            )
        elif days_left <= warn_days:
            emitted_expiry = True
            findings.append(
                Finding(
                    category="TLS",
                    target=target,
                    title=f"TLS Certificate Expiring Within {warn_days} Days ({days_left} Days Left)",
                    description=(
                        f"The TLS certificate on {target} expires on {expiry_dt.strftime('%Y-%m-%d')}."
                    ),
                    severity=Severity.MEDIUM,
                    remediation="Schedule TLS certificate renewal and confirm automated renewal is active.",
                )
            )

    if not trusted:
        err_lower = verify_error.lower()
        if "expired" in err_lower and not emitted_expiry:
            findings.append(
                Finding(
                    category="TLS",
                    target=target,
                    title="Expired TLS Certificate",
                    description=f"TLS certificate verification on {target} failed: {verify_error}.",
                    severity=Severity.CRITICAL,
                    remediation="Renew and deploy a valid TLS certificate immediately.",
                )
            )
        elif (
            "self-signed" in err_lower
            or "self signed" in err_lower
            or "unable to get local issuer" in err_lower
        ):
            findings.append(
                Finding(
                    category="TLS",
                    target=target,
                    title="Untrusted or Self-Signed TLS Certificate",
                    description=(
                        f"Endpoint {target} presented an untrusted or self-signed certificate "
                        f"({verify_error or 'unknown issuer'})."
                    ),
                    severity=Severity.LOW,
                    remediation=(
                        "Use a certificate signed by a trusted CA or internal PKI distributed to clients."
                    ),
                )
            )
        elif "expired" not in err_lower:
            findings.append(
                Finding(
                    category="TLS",
                    target=target,
                    title="TLS Certificate Verification Failed",
                    description=f"TLS verification failed on {target}: {verify_error or 'verification error'}.",
                    severity=Severity.MEDIUM,
                    remediation="Ensure the certificate hostname/SANs and intermediate chain match the endpoint.",
                )
            )

    return findings


def run_tls_audit(
    config: dict[str, Any],
    console: Console | None = None,
) -> list[Finding]:
    """Audit TLS/SSL endpoints for expired/untrusted certificates and deprecated protocols.

    Args:
        config: The ``tls`` section from the AegisInfra configuration.
        console: Optional Rich console for status/warning output.

    Returns:
        A list of discovered TLS security findings.
    """
    out = console or Console()
    if not config.get("enabled", False):
        return []

    raw_targets = config.get("targets") or []
    raw_ports = config.get("ports") or list(_DEFAULT_TLS_PORTS)
    timeout = max(0.1, min(float(config.get("timeout", 2.0)), 30.0))
    max_workers = max(1, int(config.get("max_workers", 20)))
    warn_days = max(1, int(config.get("warn_days", 30)))
    critical_days = max(0, int(config.get("critical_days", 14)))

    hosts = _expand_targets(raw_targets, out)
    parsed_ports: set[int] = set()
    for p in raw_ports:
        try:
            port_num = int(p)
        except (TypeError, ValueError):
            out.print(f"[yellow]Warning: Ignoring invalid TLS port entry '{p}'.[/yellow]")
            continue
        if 1 <= port_num <= 65535:
            parsed_ports.add(port_num)
    ports = sorted(parsed_ports)

    if not hosts or not ports:
        out.print("[yellow]Warning: TLS audit skipped (no valid targets or ports configured).[/yellow]")
        return []

    findings: list[Finding] = []
    tasks = [(host, port) for host in hosts for port in ports]
    worker_count = min(max_workers, len(tasks))

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        future_map = {
            executor.submit(_probe_tls, host, port, timeout): (host, port)
            for host, port in tasks
        }
        for future in as_completed(future_map):
            try:
                result = future.result()
                if result is not None:
                    findings.extend(_evaluate_tls_result(result, warn_days=warn_days, critical_days=critical_days))
            except Exception as exc:
                host, port = future_map[future]
                out.print(f"[yellow]Warning: Error probing TLS on {host}:{port}: {exc}[/yellow]")

    return findings
