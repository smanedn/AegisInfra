"""Unit tests for storage/history.py and CLI history/--baseline latest."""

from pathlib import Path
from unittest.mock import patch

import yaml
from typer.testing import CliRunner

from main import app
from models import Finding, Severity
from storage.history import HistoryStore

runner = CliRunner()


def test_history_store_save_list_latest_and_trend(tmp_path: Path) -> None:
    db_path = tmp_path / "history.db"
    store = HistoryStore(db_path)

    payload_1 = {
        "schema_version": "2.0",
        "metadata": {"hostname": "node-a", "timestamp": "2026-01-01 00:00:00 UTC", "total_findings": 1},
        "score": {"current": 85},
        "summary": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        "findings": [{"category": "Network", "target": "127.0.0.1:21", "title": "FTP", "severity": "HIGH"}],
    }
    payload_2 = {
        "schema_version": "2.0",
        "metadata": {"hostname": "node-a", "timestamp": "2026-01-02 00:00:00 UTC", "total_findings": 0},
        "score": {"current": 100},
        "summary": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        "findings": [],
    }

    id1 = store.save_run(payload_1)
    id2 = store.save_run(payload_2)
    assert id2 > id1

    runs = store.list_runs(limit=5, hostname="node-a")
    assert len(runs) == 2
    assert runs[0]["score"] == 100

    latest = store.get_latest_payload(hostname="node-a")
    assert latest is not None
    assert latest["score"]["current"] == 100

    trend = store.get_score_trend(hostname="node-a", limit=5)
    assert [pt["score"] for pt in trend] == [85, 100]


def test_cli_save_history_baseline_latest_and_history_command(tmp_path: Path) -> None:
    db_path = tmp_path / "aegis_history.db"
    out_dir = tmp_path / "reports"
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "general": {
                    "output_dir": str(out_dir),
                    "save_history": False,
                    "history_db": str(db_path),
                },
                "network": {"enabled": False},
                "tls": {"enabled": False},
                "http": {"enabled": False},
                "docker": {"enabled": False},
                "proxmox": {"enabled": False},
                "host": {"enabled": False},
            }
        ),
        encoding="utf-8",
    )

    first_finding = [
        Finding(
            category="Network",
            target="127.0.0.1:80",
            title="Unencrypted HTTP Service Exposed",
            description="HTTP open",
            severity=Severity.MEDIUM,
            remediation="Use HTTPS",
        )
    ]

    with (
        patch("main.run_network_scan", return_value=first_finding),
        patch("main.run_tls_audit", return_value=[]),
        patch("main.run_http_audit", return_value=[]),
        patch("main.run_docker_audit", return_value=[]),
        patch("main.run_proxmox_audit", return_value=[]),
        patch("main.run_host_audit", return_value=[]),
    ):
        res1 = runner.invoke(
            app,
            ["scan", "-c", str(cfg_path), "--save-history", "--non-interactive"],
        )
    assert res1.exit_code == 0, res1.output

    with (
        patch("main.run_network_scan", return_value=[]),
        patch("main.run_tls_audit", return_value=[]),
        patch("main.run_http_audit", return_value=[]),
        patch("main.run_docker_audit", return_value=[]),
        patch("main.run_proxmox_audit", return_value=[]),
        patch("main.run_host_audit", return_value=[]),
    ):
        res2 = runner.invoke(
            app,
            ["scan", "-c", str(cfg_path), "--save-history", "--baseline", "latest", "--non-interactive"],
        )
    assert res2.exit_code == 0, res2.output
    norm_res2 = " ".join(res2.output.split())
    assert "Drift Detection Summary" in norm_res2
    assert "Resolved Findings" in norm_res2

    hist_res = runner.invoke(app, ["history", "--db", str(db_path)])
    assert hist_res.exit_code == 0, hist_res.output
    assert "Audit History (2 runs)" in " ".join(hist_res.output.split())
