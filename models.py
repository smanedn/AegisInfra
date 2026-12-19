"""Core data models for AegisInfra security audit findings and reports."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from datetime import date
from enum import Enum
from typing import Any

__version__ = "2.0.0"


class Severity(str, Enum):
    """Security finding severity levels ordered from highest to lowest risk."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


@dataclass(slots=True)
class Finding:
    """Represents a single security finding discovered during an audit."""

    category: str
    target: str
    title: str
    description: str
    severity: Severity
    remediation: str
    fix_id: str | None = None
    fix_description: str | None = None
    suppressed: bool = False
    suppression_reason: str | None = None
    rule_id: str | None = None
    standards: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into a JSON-friendly dictionary."""
        return {
            "category": self.category,
            "target": self.target,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "remediation": self.remediation,
            "fix_id": self.fix_id,
            "fix_description": self.fix_description,
            "suppressed": self.suppressed,
            "suppression_reason": self.suppression_reason,
            "rule_id": self.rule_id,
            "standards": list(self.standards),
        }


@dataclass(slots=True)
class RemediationLog:
    """Records a remediation action (applied, previewed, skipped, or failed)."""

    timestamp: str
    target: str
    action: str
    status: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize remediation log entry into a JSON-friendly dictionary."""
        return {
            "timestamp": self.timestamp,
            "target": self.target,
            "action": self.action,
            "status": self.status,
        }


@dataclass(slots=True)
class AuditReport:
    """Aggregates all security findings and metadata for an audit run."""

    timestamp: str
    hostname: str
    findings: list[Finding] = field(default_factory=list)
    remediations: list[RemediationLog] = field(default_factory=list)

    def add_finding(self, finding: Finding) -> None:
        """Append a security finding to the report."""
        self.findings.append(finding)

    def summary(self) -> dict[str, int]:
        """Return a mapping of severity level names to finding counts."""
        counts: dict[str, int] = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def sorted_findings(self) -> list[Finding]:
        """Return findings sorted from most severe (CRITICAL) to least (INFO)."""
        return sorted(
            self.findings,
            key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.category, f.target),
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the audit report into a JSON-friendly dictionary."""
        return {
            "timestamp": self.timestamp,
            "hostname": self.hostname,
            "version": __version__,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "remediations": [r.to_dict() for r in self.remediations],
        }


@dataclass(slots=True)
class SuppressionRule:
    """Defines a policy rule to suppress accepted or false-positive findings."""

    reason: str
    category: str | None = None
    target: str | None = None
    title: str | None = None
    fix_id: str | None = None
    rule_id: str | None = None
    expires: str | None = None

    def is_expired(self, today: date | None = None) -> bool:
        """Return True if the rule has an expires date before today."""
        if not self.expires:
            return False
        exp_date = date.fromisoformat(self.expires.strip())
        return exp_date < (today or date.today())

    def matches(self, finding: Finding) -> bool:
        """Return True if all specified criteria match the given finding."""
        if not any([self.category, self.target, self.title, self.fix_id, self.rule_id]):
            return False
        if self.category and finding.category.lower() != self.category.strip().lower():
            return False
        if self.fix_id and (finding.fix_id or "").lower() != self.fix_id.strip().lower():
            return False
        if self.rule_id and (finding.rule_id or "").lower() != self.rule_id.strip().lower():
            return False
        if self.target and not fnmatch.fnmatch(finding.target.lower(), self.target.strip().lower()):
            return False
        if self.title and self.title.strip().lower() not in finding.title.lower():
            return False
        return True


def apply_suppressions(
    report: AuditReport,
    raw_rules: list[dict[str, Any]],
    today: date | None = None,
) -> tuple[int, list[str]]:
    """Apply configured suppression rules to findings in-place.

    Returns ``(suppressed_count, warnings)``.
    """
    warnings: list[str] = []
    active_rules: list[SuppressionRule] = []

    for idx, entry in enumerate(raw_rules, start=1):
        if not isinstance(entry, dict):
            warnings.append(f"Suppression rule #{idx} is not a mapping; skipped.")
            continue
        reason = str(entry.get("reason") or "").strip()
        if not reason:
            warnings.append(f"Suppression rule #{idx} is missing a required 'reason'; skipped.")
            continue
        rule = SuppressionRule(
            reason=reason,
            category=str(entry["category"]).strip() if entry.get("category") else None,
            target=str(entry["target"]).strip() if entry.get("target") else None,
            title=str(entry["title"]).strip() if entry.get("title") else None,
            fix_id=str(entry["fix_id"]).strip() if entry.get("fix_id") else None,
            rule_id=str(entry["rule_id"]).strip() if entry.get("rule_id") else None,
            expires=str(entry["expires"]).strip() if entry.get("expires") else None,
        )
        if not any([rule.category, rule.target, rule.title, rule.fix_id, rule.rule_id]):
            warnings.append(f"Suppression rule #{idx} has no matching fields; skipped.")
            continue
        try:
            if rule.is_expired(today=today):
                warnings.append(
                    f"Suppression rule #{idx} expired on {rule.expires} ({rule.reason}); ignored."
                )
                continue
        except ValueError:
            warnings.append(
                f"Suppression rule #{idx} has invalid expires date '{rule.expires}'; skipped."
            )
            continue
        active_rules.append(rule)

    suppressed_count = 0
    for finding in report.findings:
        if finding.suppressed:
            continue
        for rule in active_rules:
            if rule.matches(finding):
                finding.suppressed = True
                finding.suppression_reason = rule.reason
                suppressed_count += 1
                break

    return suppressed_count, warnings
