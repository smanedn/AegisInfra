"""Stable rule identifiers and CIS/OWASP compliance framework mappings."""

from __future__ import annotations

from typing import Any

from models import Finding

_FIX_ID_STANDARDS: dict[str, tuple[str, list[str]]] = {
    "docker.privileged": ("DOC-001", ["CIS-Docker-5.4", "OWASP-A05:2021"]),
    "docker.sensitive_mount": ("DOC-002", ["CIS-Docker-5.31", "OWASP-A01:2021"]),
    "docker.wildcard_port": ("DOC-003", ["CIS-Docker-5.13", "OWASP-A05:2021"]),
    "docker.dangerous_caps": ("DOC-006", ["CIS-Docker-5.3", "OWASP-A05:2021"]),
    "docker.no_new_privileges": ("DOC-008", ["CIS-Docker-5.25", "OWASP-A05:2021"]),
    "docker.prune_images": ("DOC-010", ["CIS-Docker-4.1", "OWASP-A06:2021"]),
    "proxmox.cluster_firewall": ("PVE-001", ["CIS-Linux-3.5", "OWASP-A05:2021"]),
    "proxmox.node_firewall": ("PVE-002", ["CIS-Linux-3.5", "OWASP-A05:2021"]),
    "proxmox.guest_firewall": ("PVE-003", ["CIS-Linux-3.5", "OWASP-A05:2021"]),
    "host.ssh_hardening": ("HOST-001", ["CIS-Linux-5.2", "OWASP-A07:2021"]),
    "http.security_headers": ("HTTP-002", ["OWASP-A05:2021"]),
}

_TITLE_STANDARDS: list[tuple[str, str, str, list[str]]] = [
    ("Network", "Unauthenticated Docker Daemon API", "NET-001", ["CIS-Docker-3.1", "OWASP-A01:2021"]),
    ("Network", "Telnet", "NET-002", ["CIS-Linux-2.3.4", "OWASP-A02:2021"]),
    ("Network", "Redis", "NET-003", ["OWASP-A01:2021", "OWASP-A05:2021"]),
    ("Network", "MongoDB", "NET-004", ["OWASP-A01:2021", "OWASP-A05:2021"]),
    ("Network", "FTP", "NET-005", ["OWASP-A02:2021"]),
    ("Network", "SMB", "NET-006", ["OWASP-A05:2021"]),
    ("Network", "NetBIOS", "NET-007", ["OWASP-A05:2021"]),
    ("Network", "Unencrypted HTTP", "NET-008", ["OWASP-A02:2021"]),
    ("Network", "Database", "NET-009", ["OWASP-A05:2021"]),
    ("Network", "", "NET-010", ["CIS-Linux-3.5"]),
    ("TLS", "Expired TLS Certificate", "TLS-001", ["OWASP-A02:2021", "OWASP-A07:2021"]),
    ("TLS", "Deprecated TLS Protocol", "TLS-002", ["OWASP-A02:2021"]),
    ("TLS", "Expiring", "TLS-003", ["OWASP-A02:2021"]),
    ("TLS", "", "TLS-004", ["OWASP-A02:2021"]),
    ("HTTP", "Does Not Redirect to HTTPS", "HTTP-001", ["OWASP-A02:2021"]),
    ("HTTP", "Strict-Transport-Security", "HTTP-002", ["OWASP-A02:2021", "OWASP-A05:2021"]),
    ("HTTP", "X-Content-Type-Options", "HTTP-003", ["OWASP-A05:2021"]),
    ("HTTP", "Clickjacking", "HTTP-004", ["OWASP-A05:2021"]),
    ("HTTP", "Content-Security-Policy", "HTTP-005", ["OWASP-A05:2021"]),
    ("HTTP", "Version Disclosed", "HTTP-006", ["OWASP-A05:2021"]),
    ("HTTP", "Cookie", "HTTP-007", ["OWASP-A02:2021", "OWASP-A07:2021"]),
    ("HTTP", "Sensitive Endpoint", "HTTP-008", ["OWASP-A01:2021", "OWASP-A05:2021"]),
    ("Docker", "Host Namespace", "DOC-004", ["CIS-Docker-5.9", "CIS-Docker-5.15"]),
    ("Docker", "Run as Root", "DOC-005", ["CIS-Docker-4.1", "OWASP-A05:2021"]),
    ("Docker", "Secrets Exposed", "DOC-007", ["OWASP-A07:2021", "OWASP-A02:2021"]),
    ("Docker", "Memory Limit", "DOC-009", ["CIS-Docker-5.10"]),
    ("Docker", "Mutable ':latest'", "DOC-011", ["OWASP-A08:2021"]),
    ("Proxmox", "Privileged LXC", "PVE-004", ["CIS-Linux-5.3", "OWASP-A01:2021"]),
    ("Proxmox", "Risky Features", "PVE-005", ["OWASP-A05:2021"]),
    ("Proxmox", "Privilege Separation", "PVE-006", ["OWASP-A01:2021", "OWASP-A07:2021"]),
    ("Host", "Empty Passwords", "HOST-001", ["CIS-Linux-5.2.8", "OWASP-A07:2021"]),
    ("Host", "Direct Root Login", "HOST-002", ["CIS-Linux-5.2.10", "OWASP-A07:2021"]),
    ("Host", "Password Authentication", "HOST-003", ["CIS-Linux-5.2.12", "OWASP-A07:2021"]),
    ("Host", "X11 Forwarding", "HOST-004", ["CIS-Linux-5.2.6"]),
    ("Host", "MaxAuthTries", "HOST-005", ["CIS-Linux-5.2.7"]),
    ("Host", "Permissive Sensitive Host File", "HOST-006", ["CIS-Linux-6.1.2", "OWASP-A01:2021"]),
    ("Host", "Host Firewall", "HOST-007", ["CIS-Linux-3.5"]),
]


def enrich_finding(finding: Finding) -> Finding:
    """Populate stable rule_id and CIS/OWASP compliance standards if missing."""
    matched_rule_id: str | None = finding.rule_id
    matched_standards: list[str] = list(finding.standards)

    for cat, needle, rule_id, stds in _TITLE_STANDARDS:
        if finding.category == cat and (not needle or needle.lower() in finding.title.lower()):
            if matched_rule_id is None:
                matched_rule_id = rule_id
            if not matched_standards:
                matched_standards = list(stds)
            break

    if finding.fix_id and finding.fix_id in _FIX_ID_STANDARDS:
        fix_rule_id, fix_stds = _FIX_ID_STANDARDS[finding.fix_id]
        if matched_rule_id is None:
            matched_rule_id = fix_rule_id
        if not matched_standards:
            matched_standards = list(fix_stds)

    finding.rule_id = matched_rule_id
    finding.standards = matched_standards
    return finding


def enrich_findings(findings: list[Finding]) -> list[Finding]:
    """Enrich a list of findings with rule IDs and compliance mappings."""
    for item in findings:
        enrich_finding(item)
    return findings


def compute_compliance_summary(finding_views: list[dict[str, Any]]) -> dict[str, int]:
    """Count active (not FIXED/SUPPRESSED) findings per compliance framework control."""
    counts: dict[str, int] = {}
    for view in finding_views:
        if view["fix_status"] in {"FIXED", "SUPPRESSED"}:
            continue
        for std in view["finding"].standards:
            counts[std] = counts.get(std, 0) + 1
    return dict(sorted(counts.items()))
