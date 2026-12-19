"""Modular scanner plugin registry for AegisInfra."""

from __future__ import annotations

import importlib.util
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rich.console import Console

from models import Finding

ScannerRunner = Callable[[dict[str, Any], Console | None], list[Finding]]


@dataclass(frozen=True, slots=True)
class ScannerSpec:
    """Descriptor for an audit scanner module or plugin."""

    key: str
    label: str
    category: str
    runner: ScannerRunner


class ScannerRegistry:
    """Registry managing built-in and dynamically loaded security scanners."""

    def __init__(self) -> None:
        self._specs: dict[str, ScannerSpec] = {}

    def register(self, spec: ScannerSpec) -> None:
        """Register or replace a scanner specification by normalized lowercase key."""
        normalized_key = spec.key.strip().lower()
        if not normalized_key:
            raise ValueError("Scanner key cannot be empty.")
        self._specs[normalized_key] = ScannerSpec(
            key=normalized_key,
            label=spec.label,
            category=spec.category,
            runner=spec.runner,
        )

    def keys(self) -> list[str]:
        """Return registered scanner keys in registration order."""
        return list(self._specs.keys())

    def list_specs(self) -> list[ScannerSpec]:
        """Return all registered scanner specifications."""
        return list(self._specs.values())

    def resolve(
        self,
        only: list[str] | None = None,
        skip: list[str] | None = None,
    ) -> list[ScannerSpec]:
        """Return selected scanner specs after applying --only and --skip filters."""
        available = set(self._specs.keys())

        only_set: set[str] | None = None
        if only:
            only_set = {item.strip().lower() for item in only if item.strip()}
            unknown = sorted(only_set - available)
            if unknown:
                raise ValueError(
                    f"Unknown scanner(s) in --only: {', '.join(unknown)}. "
                    f"Available: {', '.join(self.keys())}"
                )

        skip_set: set[str] = set()
        if skip:
            skip_set = {item.strip().lower() for item in skip if item.strip()}
            unknown = sorted(skip_set - available)
            if unknown:
                raise ValueError(
                    f"Unknown scanner(s) in --skip: {', '.join(unknown)}. "
                    f"Available: {', '.join(self.keys())}"
                )

        selected: list[ScannerSpec] = []
        for key, spec in self._specs.items():
            if only_set is not None and key not in only_set:
                continue
            if key in skip_set:
                continue
            selected.append(spec)
        return selected

    def load_local_plugins(self, plugins_dir: str | Path) -> list[str]:
        """Load Python plugin modules from plugins_dir exposing a register(registry) hook."""
        directory = Path(plugins_dir)
        if not directory.is_dir():
            return []

        loaded: list[str] = []
        for plugin_file in sorted(directory.glob("*.py")):
            if plugin_file.name.startswith("_"):
                continue
            mod_name = f"aegisinfra_plugin_{plugin_file.stem}"
            spec = importlib.util.spec_from_file_location(mod_name, plugin_file)
            if spec is None or spec.loader is None:
                continue
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            register_fn = getattr(module, "register", None)
            if callable(register_fn):
                register_fn(self)
                loaded.append(plugin_file.stem)
        return loaded


def build_default_registry(
    runners: dict[str, ScannerRunner] | None = None,
) -> ScannerRegistry:
    """Create a ScannerRegistry populated with all built-in AegisInfra scanners."""
    from scanner.docker_audit import run_docker_audit
    from scanner.host_audit import run_host_audit
    from scanner.http_audit import run_http_audit
    from scanner.network import run_network_scan
    from scanner.proxmox_audit import run_proxmox_audit
    from scanner.tls_audit import run_tls_audit

    resolved: dict[str, ScannerRunner] = {
        "network": run_network_scan,
        "tls": run_tls_audit,
        "http": run_http_audit,
        "docker": run_docker_audit,
        "proxmox": run_proxmox_audit,
        "host": run_host_audit,
    }
    if runners:
        resolved.update(runners)

    registry = ScannerRegistry()
    registry.register(ScannerSpec("network", "Network & Port Scan", "Network", resolved["network"]))
    registry.register(ScannerSpec("tls", "TLS/SSL Audit", "TLS", resolved["tls"]))
    registry.register(ScannerSpec("http", "HTTP Security Audit", "HTTP", resolved["http"]))
    registry.register(ScannerSpec("docker", "Docker Security Audit", "Docker", resolved["docker"]))
    registry.register(ScannerSpec("proxmox", "Proxmox VE Audit", "Proxmox", resolved["proxmox"]))
    registry.register(ScannerSpec("host", "Host & SSH Hardening Audit", "Host", resolved["host"]))
    return registry
