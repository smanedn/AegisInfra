"""Unit tests for config_schema.py and validate-config CLI command."""

from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from config_schema import interpolate_env_vars, validate_config_dict
from main import app

runner = CliRunner()


def test_env_var_interpolation_and_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AEGIS_TEST_TOKEN", "secret-123")
    raw = {
        "proxmox": {
            "enabled": True,
            "host": "${AEGIS_TEST_HOST:-192.0.2.50}",
            "token_value": "${AEGIS_TEST_TOKEN}",
        }
    }
    expanded = interpolate_env_vars(raw)
    assert expanded["proxmox"]["host"] == "192.0.2.50"
    assert expanded["proxmox"]["token_value"] == "secret-123"

    cfg = validate_config_dict(raw)
    assert cfg.proxmox.host == "192.0.2.50"
    assert cfg.proxmox.token_value == "secret-123"


def test_missing_env_var_and_invalid_schema_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MISSING_AEGIS_VAR", raising=False)
    with pytest.raises(ValueError, match="MISSING_AEGIS_VAR"):
        validate_config_dict({"proxmox": {"token_value": "${MISSING_AEGIS_VAR}"}})

    with pytest.raises(ValidationError):
        validate_config_dict({"proxmox": {"port": 99999}})

    with pytest.raises(ValidationError):
        validate_config_dict({"unknown_section": {"enabled": True}})


def test_cli_validate_config_command(tmp_path: Path) -> None:
    nested_dir = tmp_path / "subdir_with_long_name_for_wrap_test"
    nested_dir.mkdir(parents=True, exist_ok=True)
    valid_cfg = nested_dir / "valid.yaml"
    valid_cfg.write_text("network:\n  enabled: true\n", encoding="utf-8")
    res_ok = runner.invoke(app, ["validate-config", "-c", str(valid_cfg)])
    assert res_ok.exit_code == 0, res_ok.output
    assert "is valid" in " ".join(res_ok.output.split())

    bad_cfg = nested_dir / "bad.yaml"
    bad_cfg.write_text("network:\n  timeout: -5\n", encoding="utf-8")
    res_bad = runner.invoke(app, ["validate-config", "-c", str(bad_cfg)])
    assert res_bad.exit_code == 1
    assert "Invalid configuration" in " ".join(res_bad.output.split())
