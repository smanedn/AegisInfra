"""Unit tests for scanner/registry.py."""

from pathlib import Path

import pytest

from scanner.registry import ScannerRegistry, build_default_registry


def test_registry_resolve_only_skip_and_unknown() -> None:
    registry = build_default_registry()
    assert registry.keys() == ["network", "tls", "http", "docker", "proxmox", "host"]

    only_specs = registry.resolve(only=["TLS", "host"])
    assert [s.key for s in only_specs] == ["tls", "host"]

    skip_specs = registry.resolve(skip=["proxmox", "host"])
    assert [s.key for s in skip_specs] == ["network", "tls", "http", "docker"]

    with pytest.raises(ValueError, match="Unknown scanner"):
        registry.resolve(only=["nonexistent"])


def test_registry_loads_local_plugin(tmp_path: Path) -> None:
    plugin_file = tmp_path / "custom_check.py"
    plugin_file.write_text(
        "from models import Finding, Severity\n"
        "from scanner.registry import ScannerSpec\n\n"
        "def _run(cfg, console=None):\n"
        "    return [Finding(category='Custom', target='local', title='Custom Check', "
        "description='Triggered', severity=Severity.INFO, remediation='None')]\n\n"
        "def register(registry):\n"
        "    registry.register(ScannerSpec('custom', 'Custom Plugin', 'Custom', _run))\n",
        encoding="utf-8",
    )

    registry = ScannerRegistry()
    loaded = registry.load_local_plugins(tmp_path)
    assert loaded == ["custom_check"]
    specs = registry.resolve()
    assert [s.key for s in specs] == ["custom"]
    findings = specs[0].runner({}, None)
    assert len(findings) == 1
    assert findings[0].title == "Custom Check"
