"""Unit tests for CLI commands and policy gates in main.py."""

import json
from pathlib import Path
from unittest.mock import patch

import yaml
from typer.testing import CliRunner

from main import app
from models import Finding, Severity

runner = CliRunner()


def _write_minimal_config(tmp_path: Path, suppressions: list[dict[str, str]] | None = None) -> Path:
    cfg_path = tmp_path / "config.yaml"
    cfg = {
        "general": {
            "output_dir": str(tmp_path / "reports"),
            "generate_pdf": False,
            "generate_json": False,
            "generate_sarif": False,
        },
        "network": {"enabled": False},
        "tls": {"enabled": False},
        "http": {"enabled": False},
        "docker": {"enabled": False},
        "proxmox": {"enabled": False},
        "host": {"enabled": False},
        "suppressions": suppressions or [],
    }
    cfg_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return cfg_path


def test_cli_scan_json_export(tmp_path: Path) -> None:
    cfg_path = _write_minimal_config(tmp_path)
    out_dir = tmp_path / "out"
    sample = [
        Finding(
            category="Network",
            target="127.0.0.1:80",
            title="HTTP Open",
            description="Plain HTTP",
            severity=Severity.MEDIUM,
            remediation="Use HTTPS",
        )
    ]

    with (
        patch("main.run_network_scan", return_value=sample),
        patch("main.run_docker_audit", return_value=[]),
        patch("main.run_proxmox_audit", return_value=[]),
    ):
        result = runner.invoke(
            app,
            ["scan", "-c", str(cfg_path), "-o", str(out_dir), "--json", "--non-interactive"],
        )

    assert result.exit_code == 0, result.output
    assert len(list(out_dir.glob("aegis_report_*.html"))) == 1
    assert len(list(out_dir.glob("aegis_report_*.json"))) == 1


def test_cli_scan_fail_on_gate(tmp_path: Path) -> None:
    cfg_path = _write_minimal_config(tmp_path)
    out_dir = tmp_path / "out"

    high_finding = [
        Finding(
            category="Network",
            target="127.0.0.1:21",
            title="FTP Exposed",
            description="Plaintext FTP",
            severity=Severity.HIGH,
            remediation="Use SFTP",
        )
    ]
    medium_finding = [
        Finding(
            category="Network",
            target="127.0.0.1:80",
            title="HTTP Open",
            description="Plain HTTP",
            severity=Severity.MEDIUM,
            remediation="Use HTTPS",
        )
    ]

    with (
        patch("main.run_network_scan", return_value=high_finding),
        patch("main.run_docker_audit", return_value=[]),
        patch("main.run_proxmox_audit", return_value=[]),
    ):
        res_fail = runner.invoke(
            app,
            ["scan", "-c", str(cfg_path), "-o", str(out_dir), "--fail-on", "HIGH", "--non-interactive"],
        )
    assert res_fail.exit_code == 2
    assert "Policy gate failed" in " ".join(res_fail.output.split())

    with (
        patch("main.run_network_scan", return_value=medium_finding),
        patch("main.run_docker_audit", return_value=[]),
        patch("main.run_proxmox_audit", return_value=[]),
    ):
        res_pass = runner.invoke(
            app,
            ["scan", "-c", str(cfg_path), "-o", str(out_dir), "--fail-on", "HIGH", "--non-interactive"],
        )
    assert res_pass.exit_code == 0


def test_cli_scan_fail_on_invalid_severity(tmp_path: Path) -> None:
    cfg_path = _write_minimal_config(tmp_path)
    result = runner.invoke(
        app,
        ["scan", "-c", str(cfg_path), "--fail-on", "BOGUS", "--non-interactive"],
    )
    assert result.exit_code == 1
    assert "Invalid --fail-on severity" in " ".join(result.output.split())


def test_cli_scan_sarif_baseline_and_suppressions_gate(tmp_path: Path) -> None:
    cfg_path = _write_minimal_config(
        tmp_path,
        suppressions=[
            {
                "category": "Network",
                "target": "127.0.0.1:21",
                "reason": "Accepted internal FTP",
            }
        ],
    )
    out_dir = tmp_path / "out"
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "metadata": {"hostname": "test", "timestamp": "2026-01-01 00:00:00 UTC"},
                "score": {"current": 100},
                "findings": [],
            }
        ),
        encoding="utf-8",
    )

    sample = [
        Finding(
            category="Network",
            target="127.0.0.1:21",
            title="FTP Exposed",
            description="Plaintext FTP",
            severity=Severity.HIGH,
            remediation="Use SFTP",
        ),
        Finding(
            category="TLS",
            target="127.0.0.1:443",
            title="Untrusted or Self-Signed TLS Certificate",
            description="Self-signed",
            severity=Severity.LOW,
            remediation="Use trusted CA",
        ),
    ]

    with (
        patch("main.run_network_scan", return_value=[sample[0]]),
        patch("main.run_tls_audit", return_value=[sample[1]]),
        patch("main.run_docker_audit", return_value=[]),
        patch("main.run_proxmox_audit", return_value=[]),
    ):
        result = runner.invoke(
            app,
            [
                "scan",
                "-c",
                str(cfg_path),
                "-o",
                str(out_dir),
                "--sarif",
                "--baseline",
                str(baseline_path),
                "--fail-on",
                "HIGH",
                "--non-interactive",
            ],
        )

    assert result.exit_code == 0, result.output
    assert "Drift Detection Summary" in " ".join(result.output.split())
    assert len(list(out_dir.glob("aegis_report_*.sarif"))) == 1


def test_cli_only_skip_and_rule_id_suppression(tmp_path: Path) -> None:
    cfg_path = _write_minimal_config(
        tmp_path,
        suppressions=[{"rule_id": "NET-005", "reason": "Suppressed via stable rule_id"}],
    )
    out_dir = tmp_path / "out"
    ftp_finding = Finding(
        category="Network",
        target="127.0.0.1:21",
        title="Unencrypted FTP Service Exposed",
        description="Plaintext FTP",
        severity=Severity.HIGH,
        remediation="Use SFTP",
    )

    with (
        patch("main.run_network_scan", return_value=[ftp_finding]) as mock_net,
        patch("main.run_tls_audit", return_value=[]) as mock_tls,
        patch("main.run_http_audit", return_value=[]) as mock_http,
        patch("main.run_docker_audit", return_value=[]) as mock_docker,
        patch("main.run_proxmox_audit", return_value=[]) as mock_proxmox,
        patch("main.run_host_audit", return_value=[]) as mock_host,
    ):
        res = runner.invoke(
            app,
            [
                "scan",
                "-c",
                str(cfg_path),
                "-o",
                str(out_dir),
                "--only",
                "network,tls",
                "--skip",
                "tls",
                "--fail-on",
                "HIGH",
                "--non-interactive",
            ],
        )

    assert res.exit_code == 0, res.output
    mock_net.assert_called_once()
    mock_tls.assert_not_called()
    mock_http.assert_not_called()
    mock_docker.assert_not_called()
    mock_proxmox.assert_not_called()
    mock_host.assert_not_called()
