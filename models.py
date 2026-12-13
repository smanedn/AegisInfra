"""Core data models for AegisInfra security audit findings and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

__version__ = "1.0.0"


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
