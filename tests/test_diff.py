"""Unit tests for reporter/diff.py and the CLI diff command."""

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from main import app
from reporter.diff import diff_report_files, diff_reports

runner = CliRunner()


def _sample_json_report(
    hostname: str,
    score: int,
    findings: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "metadata": {
            "hostname": hostname,
            "timestamp": "2026-01-01 00:00:00 UTC",
            "total_findings": len(findings),
        },
        "score": {"current": score},
        "findings": findings,
    }


def test_diff_reports_identifies_new_resolved_unchanged_and_delta() -> None:
    f_ssh = {"category": "Network", "target": "127.0.0.1:22", "title": "SSH Open", "severity": "INFO"}
    f_http = {"category": "Network", "target": "127.0.0.1:80", "title": "HTTP Open", "severity": "MEDIUM"}
    f_redis = {"category": "Network", "target": "127.0.0.1:6379", "title": "Exposed Redis", "severity": "CRITICAL"}
    f_suppressed = {
        "category": "TLS",
        "target": "127.0.0.1:443",
        "title": "Self-Signed",
        "severity": "LOW",
        "suppressed": True,
        "fix_status": "SUPPRESSED",
    }

    baseline = _sample_json_report("host-1", 70, [f_ssh, f_http, f_suppressed])
    current = _sample_json_report("host-1", 55, [f_ssh, f_redis, f_suppressed])

    drift = diff_reports(baseline, current)
    assert drift.score_delta == -15
    assert [f["title"] for f in drift.new_findings] == ["Exposed Redis"]
    assert [f["title"] for f in drift.resolved_findings] == ["HTTP Open"]
    assert [f["title"] for f in drift.unchanged_findings] == ["SSH Open"]


def test_diff_report_files_and_cli_command(tmp_path: Path) -> None:
    base_path = tmp_path / "base.json"
    curr_path = tmp_path / "curr.json"
    out_path = tmp_path / "diff.json"

    base_data = _sample_json_report(
        "srv",
        60,
        [{"category": "Network", "target": "127.0.0.1:21", "title": "FTP", "severity": "HIGH"}],
    )
    curr_data = _sample_json_report(
        "srv",
        93,
        [{"category": "Network", "target": "127.0.0.1:80", "title": "HTTP", "severity": "MEDIUM"}],
    )
    base_path.write_text(json.dumps(base_data), encoding="utf-8")
    curr_path.write_text(json.dumps(curr_data), encoding="utf-8")

    drift = diff_report_files(base_path, curr_path)
    assert drift.score_delta == 33

    result = runner.invoke(
        app,
        ["diff", str(base_path), str(curr_path), "--json-out", str(out_path)],
    )
    assert result.exit_code == 0, result.output
    assert out_path.exists()
    written = json.loads(out_path.read_text(encoding="utf-8"))
    assert written["counts"] == {"new": 1, "resolved": 1, "unchanged": 0}
    assert written["score_delta"] == 33
