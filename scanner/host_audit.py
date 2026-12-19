"""Host OS, SSH daemon, file permissions, and local firewall auditor."""

from __future__ import annotations

import glob
import os
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any

from rich.console import Console

from models import Finding, Severity


def _parse_sshd_config(path: Path, seen: set[Path] | None = None) -> dict[str, str]:
    """Parse OpenSSH sshd_config and Include directives using first-match-wins semantics."""
    resolved = path.resolve()
    visited = seen if seen is not None else set()
    if resolved in visited or not path.is_file():
        return {}
    visited.add(resolved)

    directives: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return directives

    in_match_block = False
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "#" in line:
            line = line.split("#", 1)[0].strip()
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue

        key = parts[0].strip().lower()
        val = parts[1].strip()

        if key == "match":
            in_match_block = True
            continue
        if in_match_block:
            continue

        if key == "include":
            for pattern in val.split():
                pattern_path = Path(pattern)
                if not pattern_path.is_absolute():
                    pattern_path = path.parent / pattern
                for matched in sorted(glob.glob(str(pattern_path))):
                    inc_directives = _parse_sshd_config(Path(matched), seen=visited)
                    for inc_k, inc_v in inc_directives.items():
                        directives.setdefault(inc_k, inc_v)
            continue

        directives.setdefault(key, val)

    return directives


def _audit_sshd_directives(directives: dict[str, str], source_label: str) -> list[Finding]:
    """Evaluate parsed sshd_config directives against hardening best practices."""
    findings: list[Finding] = []
    if not directives:
        return findings

    if directives.get("permitemptypasswords", "").lower() == "yes":
        findings.append(
            Finding(
                category="Host",
                target=source_label,
                title="SSH Permits Empty Passwords",
                description=f"'{source_label}' sets PermitEmptyPasswords yes, allowing unauthenticated logins.",
                severity=Severity.CRITICAL,
                remediation="Set 'PermitEmptyPasswords no' in sshd_config and reload sshd.",
                fix_id="host.ssh_hardening",
                fix_description="Generate hardened SSH drop-in config (99-aegis-ssh-hardening.conf)",
                rule_id="HOST-001",
            )
        )

    if directives.get("permitrootlogin", "").lower() == "yes":
        findings.append(
            Finding(
                category="Host",
                target=source_label,
                title="SSH Permits Direct Root Login with Password",
                description=f"'{source_label}' sets PermitRootLogin yes, exposing root to brute-force attacks.",
                severity=Severity.HIGH,
                remediation="Set 'PermitRootLogin no' (or 'prohibit-password' if strictly required).",
                fix_id="host.ssh_hardening",
                fix_description="Generate hardened SSH drop-in config (99-aegis-ssh-hardening.conf)",
                rule_id="HOST-002",
            )
        )

    if directives.get("passwordauthentication", "").lower() == "yes":
        findings.append(
            Finding(
                category="Host",
                target=source_label,
                title="SSH Password Authentication Enabled",
                description=f"'{source_label}' allows password-based SSH authentication.",
                severity=Severity.MEDIUM,
                remediation="Enforce SSH key authentication and set 'PasswordAuthentication no'.",
                fix_id="host.ssh_hardening",
                fix_description="Generate hardened SSH drop-in config (99-aegis-ssh-hardening.conf)",
                rule_id="HOST-003",
            )
        )

    if directives.get("x11forwarding", "").lower() == "yes":
        findings.append(
            Finding(
                category="Host",
                target=source_label,
                title="SSH X11 Forwarding Enabled",
                description=f"'{source_label}' enables X11Forwarding yes, expanding attack surface.",
                severity=Severity.LOW,
                remediation="Set 'X11Forwarding no' unless graphical forwarding is explicitly required.",
                fix_id="host.ssh_hardening",
                fix_description="Generate hardened SSH drop-in config (99-aegis-ssh-hardening.conf)",
                rule_id="HOST-004",
            )
        )

    raw_tries = directives.get("maxauthtries", "")
    if raw_tries:
        try:
            if int(raw_tries) > 5:
                findings.append(
                    Finding(
                        category="Host",
                        target=source_label,
                        title=f"High SSH MaxAuthTries ({raw_tries})",
                        description=f"'{source_label}' permits {raw_tries} authentication attempts per connection.",
                        severity=Severity.LOW,
                        remediation="Set 'MaxAuthTries 3' or '4' in sshd_config.",
                        fix_id="host.ssh_hardening",
                        fix_description="Generate hardened SSH drop-in config (99-aegis-ssh-hardening.conf)",
                        rule_id="HOST-005",
                    )
                )
        except ValueError:
            pass

    return findings


def _audit_sensitive_file_permissions(paths: list[str]) -> list[Finding]:
    """Check POSIX file permissions on sensitive host files."""
    if os.name == "nt":
        return []

    findings: list[Finding] = []
    for raw_path in paths:
        file_path = Path(raw_path)
        if not file_path.exists():
            continue
        try:
            mode = stat.S_IMODE(file_path.stat().st_mode)
        except OSError:
            continue
        if mode & 0o007:
            findings.append(
                Finding(
                    category="Host",
                    target=str(file_path),
                    title="Overly Permissive Sensitive Host File",
                    description=(
                        f"File '{file_path}' has world-accessible permissions ({oct(mode)})."
                    ),
                    severity=Severity.HIGH,
                    remediation=f"Restrict permissions immediately (e.g., chmod 600 '{file_path}').",
                    rule_id="HOST-006",
                )
            )
    return findings


def _audit_host_firewall() -> list[Finding]:
    """Non-intrusively check host firewall status when ufw is available on POSIX."""
    if os.name == "nt":
        return []
    ufw_bin = shutil.which("ufw")
    if not ufw_bin:
        return []
    try:
        proc = subprocess.run([ufw_bin, "status"], capture_output=True, text=True, timeout=3, check=False)
        output = (proc.stdout or "") + (proc.stderr or "")
        if "status: inactive" in output.lower():
            return [
                Finding(
                    category="Host",
                    target="ufw",
                    title="Host Firewall (UFW) Inactive",
                    description="UFW is installed on this host but currently reports Status: inactive.",
                    severity=Severity.MEDIUM,
                    remediation="Allow SSH (ufw allow OpenSSH) and enable UFW (ufw enable).",
                    rule_id="HOST-007",
                )
            ]
    except (OSError, subprocess.SubprocessError):
        pass
    return []


def run_host_audit(
    config: dict[str, Any],
    console: Console | None = None,
) -> list[Finding]:
    """Audit host SSH daemon configuration, file permissions, and local firewall posture."""
    _ = console or Console()
    if not config.get("enabled", False):
        return []

    findings: list[Finding] = []
    sshd_path = Path(str(config.get("sshd_config_path") or "/etc/ssh/sshd_config"))
    if sshd_path.exists():
        directives = _parse_sshd_config(sshd_path)
        findings.extend(_audit_sshd_directives(directives, str(sshd_path)))

    if bool(config.get("check_permissions", True)):
        sensitive_files = [str(p) for p in (config.get("sensitive_files") or ["/etc/shadow"])]
        findings.extend(_audit_sensitive_file_permissions(sensitive_files))

    if bool(config.get("check_firewall", True)):
        findings.extend(_audit_host_firewall())

    return findings
