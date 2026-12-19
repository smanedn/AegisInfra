"""HTTP security headers, cookie flags, and sensitive endpoint auditor."""

from __future__ import annotations

import re
from typing import Any

import requests
from rich.console import Console

from models import Finding, Severity

_SERVER_VERSION_RE = re.compile(r"/\d")


def _extract_set_cookie_headers(headers: Any) -> list[str]:
    """Extract all Set-Cookie header strings from a requests response."""
    raw_obj = getattr(headers, "raw", None)
    if raw_obj is not None and hasattr(raw_obj, "getlist"):
        return [str(v) for v in raw_obj.getlist("Set-Cookie")]
    val = headers.get("Set-Cookie")
    return [str(val)] if val else []


def _matches_sensitive_signature(path: str, body: str) -> bool:
    """Verify HTTP 200 body matches an expected sensitive artifact signature."""
    lowered = path.lower()
    if lowered.endswith(".env"):
        return "=" in body
    if lowered.endswith(".git/head"):
        return "ref:" in body.lower()
    if lowered.endswith("/metrics"):
        return "# help" in body.lower() or "# type" in body.lower()
    return bool(body.strip())


def _audit_http_url(
    url: str,
    timeout: float,
    verify_ssl: bool,
    check_sensitive_paths: bool,
    sensitive_paths: list[str],
    console: Console,
) -> list[Finding]:
    """Audit a single HTTP/HTTPS URL for security headers, cookies, and exposed paths."""
    findings: list[Finding] = []
    target_url = url.strip()
    if not target_url.startswith(("http://", "https://")):
        target_url = f"https://{target_url}"

    try:
        resp = requests.get(
            target_url,
            timeout=timeout,
            verify=verify_ssl,
            allow_redirects=False,
            headers={"User-Agent": "AegisInfra/2.0"},
        )
    except requests.RequestException as exc:
        console.print(f"[yellow]Warning: HTTP audit could not reach '{target_url}' ({exc}).[/yellow]")
        return findings

    lower_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
    is_https = target_url.startswith("https://")

    if not is_https:
        location = lower_headers.get("location", "")
        if resp.status_code not in {301, 302, 307, 308} or not location.lower().startswith("https://"):
            findings.append(
                Finding(
                    category="HTTP",
                    target=target_url,
                    title="HTTP Endpoint Does Not Redirect to HTTPS",
                    description=(
                        f"Plaintext endpoint '{target_url}' responded with HTTP {resp.status_code} "
                        "without redirecting to HTTPS."
                    ),
                    severity=Severity.MEDIUM,
                    remediation="Configure a 301/308 redirect from HTTP to HTTPS at your reverse proxy.",
                    rule_id="HTTP-001",
                )
            )
            return findings

    if is_https and "strict-transport-security" not in lower_headers:
        findings.append(
            Finding(
                category="HTTP",
                target=target_url,
                title="Missing Strict-Transport-Security (HSTS) Header",
                description=f"HTTPS endpoint '{target_url}' does not emit a Strict-Transport-Security header.",
                severity=Severity.MEDIUM,
                remediation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
                fix_id="http.security_headers",
                fix_description="Generate Nginx/reverse-proxy security headers snippet (aegis-security-headers.conf)",
                rule_id="HTTP-002",
            )
        )

    if lower_headers.get("x-content-type-options", "").strip().lower() != "nosniff":
        findings.append(
            Finding(
                category="HTTP",
                target=target_url,
                title="Missing X-Content-Type-Options Header",
                description=f"Endpoint '{target_url}' is missing 'X-Content-Type-Options: nosniff'.",
                severity=Severity.LOW,
                remediation="Set 'X-Content-Type-Options: nosniff' to mitigate MIME-sniffing attacks.",
                fix_id="http.security_headers",
                fix_description="Generate Nginx/reverse-proxy security headers snippet (aegis-security-headers.conf)",
                rule_id="HTTP-003",
            )
        )

    csp = lower_headers.get("content-security-policy", "")
    has_frame_ancestors = "frame-ancestors" in csp.lower()
    if "x-frame-options" not in lower_headers and not has_frame_ancestors:
        findings.append(
            Finding(
                category="HTTP",
                target=target_url,
                title="Missing Clickjacking Protection Header (X-Frame-Options / CSP)",
                description=(
                    f"Endpoint '{target_url}' sets neither X-Frame-Options nor CSP frame-ancestors."
                ),
                severity=Severity.LOW,
                remediation="Set 'X-Frame-Options: SAMEORIGIN' or CSP 'frame-ancestors 'self''.",
                fix_id="http.security_headers",
                fix_description="Generate Nginx/reverse-proxy security headers snippet (aegis-security-headers.conf)",
                rule_id="HTTP-004",
            )
        )

    if not csp:
        findings.append(
            Finding(
                category="HTTP",
                target=target_url,
                title="Missing Content-Security-Policy Header",
                description=f"Endpoint '{target_url}' does not define a Content-Security-Policy header.",
                severity=Severity.LOW,
                remediation="Define a restrictive Content-Security-Policy header tailored to your app.",
                fix_id="http.security_headers",
                fix_description="Generate Nginx/reverse-proxy security headers snippet (aegis-security-headers.conf)",
                rule_id="HTTP-005",
            )
        )

    server_hdr = lower_headers.get("server", "")
    powered_by = lower_headers.get("x-powered-by", "")
    if powered_by or _SERVER_VERSION_RE.search(server_hdr):
        disclosed_parts = [
            f"Server: {server_hdr}" if server_hdr else "",
            f"X-Powered-By: {powered_by}" if powered_by else "",
        ]
        disclosed = ", ".join(part for part in disclosed_parts if part)
        findings.append(
            Finding(
                category="HTTP",
                target=target_url,
                title="HTTP Server Technology Version Disclosed",
                description=f"Endpoint '{target_url}' exposes version/stack headers ({disclosed}).",
                severity=Severity.INFO,
                remediation="Disable server version banners (e.g., 'server_tokens off;' in Nginx).",
                fix_id="http.security_headers",
                fix_description="Generate Nginx/reverse-proxy security headers snippet (aegis-security-headers.conf)",
                rule_id="HTTP-006",
            )
        )

    cookie_headers = _extract_set_cookie_headers(resp.headers)
    insecure_cookies: list[str] = []
    for cookie_line in cookie_headers:
        lower_cookie = cookie_line.lower()
        cookie_name = cookie_line.split("=", 1)[0].strip() or "<cookie>"
        missing_flags: list[str] = []
        if "httponly" not in lower_cookie:
            missing_flags.append("HttpOnly")
        if "samesite" not in lower_cookie:
            missing_flags.append("SameSite")
        if is_https and "secure" not in lower_cookie:
            missing_flags.append("Secure")
        if missing_flags:
            insecure_cookies.append(f"{cookie_name} (missing {', '.join(missing_flags)})")

    if insecure_cookies:
        findings.append(
            Finding(
                category="HTTP",
                target=target_url,
                title="Insecure Cookie Attributes Detected",
                description=(
                    f"Endpoint '{target_url}' sets cookie(s) with weak security flags: "
                    f"{'; '.join(insecure_cookies)}."
                ),
                severity=Severity.MEDIUM,
                remediation="Set Secure, HttpOnly, and SameSite=Lax/Strict on all session cookies.",
                rule_id="HTTP-007",
            )
        )

    if check_sensitive_paths:
        base = target_url.rstrip("/")
        for path in sensitive_paths:
            clean_path = path if path.startswith("/") else f"/{path}"
            probe_url = f"{base}{clean_path}"
            try:
                probe_resp = requests.get(
                    probe_url,
                    timeout=timeout,
                    verify=verify_ssl,
                    allow_redirects=False,
                    headers={"User-Agent": "AegisInfra/2.0"},
                )
                if probe_resp.status_code == 200 and _matches_sensitive_signature(clean_path, probe_resp.text):
                    is_critical = clean_path.lower() in {"/.env", "/.git/head"}
                    findings.append(
                        Finding(
                            category="HTTP",
                            target=probe_url,
                            title=f"Sensitive Endpoint Publicly Exposed ({clean_path})",
                            description=(
                                f"Sensitive path '{clean_path}' returned HTTP 200 at '{probe_url}'."
                            ),
                            severity=Severity.CRITICAL if is_critical else Severity.HIGH,
                            remediation=(
                                f"Block external access to '{clean_path}' in your web server or reverse proxy."
                            ),
                            rule_id="HTTP-008",
                        )
                    )
            except requests.RequestException:
                continue

    return findings


def run_http_audit(
    config: dict[str, Any],
    console: Console | None = None,
) -> list[Finding]:
    """Audit configured HTTP/HTTPS URLs for security headers, cookies, and exposed paths."""
    out = console or Console()
    if not config.get("enabled", False):
        return []

    raw_urls = [str(u).strip() for u in (config.get("urls") or []) if str(u).strip()]
    if not raw_urls:
        out.print("[yellow]Warning: HTTP audit skipped (no URLs configured).[/yellow]")
        return []

    timeout = max(0.5, min(float(config.get("timeout", 5.0)), 60.0))
    verify_ssl = bool(config.get("verify_ssl", True))
    check_sensitive = bool(config.get("check_sensitive_paths", False))
    sensitive_paths = [str(p) for p in (config.get("sensitive_paths") or ["/.env", "/.git/HEAD", "/metrics"])]

    if not verify_ssl:
        try:
            import urllib3

            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:
            pass

    findings: list[Finding] = []
    for url in raw_urls:
        findings.extend(
            _audit_http_url(
                url=url,
                timeout=timeout,
                verify_ssl=verify_ssl,
                check_sensitive_paths=check_sensitive,
                sensitive_paths=sensitive_paths,
                console=out,
            )
        )
    return findings
