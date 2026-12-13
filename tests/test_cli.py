"""Unit tests for CLI commands and policy gates in main.py."""

from pathlib import Path
from unittest.mock import patch

import yaml
from typer.testing import CliRunner

from main import app
from models import Finding, Severity

runner = CliRunner()


def _write_minimal_config(tmp_path: Path) -> Path:
    cfg_path = tmp_path / "config.yaml"
    cfg = {
        "general": {"output_dir": str(tmp_path / "reports"), "generate_pdf": False, "generate_json": False},
        "network": {"enabled": False},
        "docker": {"enabled": False},
        "proxmox": {"enabled": False},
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
    assert "Policy gate failed" in res_fail.output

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
    assert "Invalid --fail-on severity" in result.output
