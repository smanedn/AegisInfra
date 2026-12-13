"""Drift detection and comparison between AegisInfra JSON audit reports."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


def load_json_report(path: str | Path) -> dict[str, Any]:
    """Load and validate an AegisInfra JSON report file."""
    file_path = Path(path)
    data = json.loads(file_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError(f"File '{file_path}' is not a valid AegisInfra JSON report.")
    return data


def finding_fingerprint(item: dict[str, Any]) -> tuple[str, str, str]:
    """Return a deterministic comparison key for a serialized finding."""
    return (
        str(item.get("category") or ""),
        str(item.get("target") or ""),
        str(item.get("title") or ""),
    )


@dataclass(slots=True)
class ReportDiff:
    """Comparison summary between a baseline JSON report and a current report."""

    baseline_hostname: str
    current_hostname: str
    baseline_timestamp: str
    current_timestamp: str
    baseline_score: int | None
    current_score: int | None
    score_delta: int | None
    new_findings: list[dict[str, Any]]
    resolved_findings: list[dict[str, Any]]
    unchanged_findings: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        """Serialize diff result into a JSON-friendly dictionary."""
        return {
            "baseline": {
                "hostname": self.baseline_hostname,
                "timestamp": self.baseline_timestamp,
                "score": self.baseline_score,
            },
            "current": {
                "hostname": self.current_hostname,
                "timestamp": self.current_timestamp,
                "score": self.current_score,
            },
            "score_delta": self.score_delta,
            "counts": {
                "new": len(self.new_findings),
                "resolved": len(self.resolved_findings),
                "unchanged": len(self.unchanged_findings),
            },
            "new_findings": self.new_findings,
            "resolved_findings": self.resolved_findings,
            "unchanged_findings": self.unchanged_findings,
        }


def _active_findings_map(report_data: dict[str, Any]) -> dict[tuple[str, str, str], dict[str, Any]]:
    mapping: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in report_data.get("findings") or []:
        if not isinstance(item, dict):
            continue
        if item.get("suppressed") or item.get("fix_status") in {"FIXED", "SUPPRESSED"}:
            continue
        fp = finding_fingerprint(item)
        if fp not in mapping:
            mapping[fp] = item
    return mapping


def diff_reports(baseline: dict[str, Any], current: dict[str, Any]) -> ReportDiff:
    """Compare two AegisInfra JSON report dictionaries and return a ReportDiff."""
    base_meta = baseline.get("metadata") or {}
    curr_meta = current.get("metadata") or {}
    base_score_obj = baseline.get("score") or {}
    curr_score_obj = current.get("score") or {}

    base_score = base_score_obj.get("current") if isinstance(base_score_obj, dict) else None
    curr_score = curr_score_obj.get("current") if isinstance(curr_score_obj, dict) else None
    score_delta = (
        int(curr_score) - int(base_score)
        if isinstance(base_score, int) and isinstance(curr_score, int)
        else None
    )

    base_map = _active_findings_map(baseline)
    curr_map = _active_findings_map(current)

    new_findings = [item for fp, item in curr_map.items() if fp not in base_map]
    resolved_findings = [item for fp, item in base_map.items() if fp not in curr_map]
    unchanged_findings = [item for fp, item in curr_map.items() if fp in base_map]

    return ReportDiff(
        baseline_hostname=str(base_meta.get("hostname") or baseline.get("hostname") or "unknown"),
        current_hostname=str(curr_meta.get("hostname") or current.get("hostname") or "unknown"),
        baseline_timestamp=str(base_meta.get("timestamp") or baseline.get("timestamp") or ""),
        current_timestamp=str(curr_meta.get("timestamp") or current.get("timestamp") or ""),
        baseline_score=int(base_score) if isinstance(base_score, int) else None,
        current_score=int(curr_score) if isinstance(curr_score, int) else None,
        score_delta=score_delta,
        new_findings=new_findings,
        resolved_findings=resolved_findings,
        unchanged_findings=unchanged_findings,
    )


def diff_report_files(baseline_path: str | Path, current_path: str | Path) -> ReportDiff:
    """Load two JSON report files and return their ReportDiff."""
    return diff_reports(load_json_report(baseline_path), load_json_report(current_path))
