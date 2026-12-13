"""HTML, JSON, and PDF security audit report generation and drift diffing."""

from reporter.diff import ReportDiff, diff_report_files, diff_reports, load_json_report
from reporter.generator import (
    build_json_payload,
    count_unfixed_at_or_above,
    generate_json_report,
    generate_report,
    generate_sarif_report,
)

__all__ = [
    "ReportDiff",
    "build_json_payload",
    "count_unfixed_at_or_above",
    "diff_report_files",
    "diff_reports",
    "generate_json_report",
    "generate_report",
    "generate_sarif_report",
    "load_json_report",
]
