"""Pydantic v2 configuration validation and environment variable interpolation."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-(.*?))?\}")


def interpolate_env_vars(data: Any) -> Any:
    """Recursively expand ${ENV_VAR} and ${ENV_VAR:-default} in config values."""
    if isinstance(data, dict):
        return {k: interpolate_env_vars(v) for k, v in data.items()}
    if isinstance(data, list):
        return [interpolate_env_vars(item) for item in data]
    if isinstance(data, str):

        def _replace(match: re.Match[str]) -> str:
            var_name = match.group(1)
            default_val = match.group(2)
            if var_name in os.environ:
                return os.environ[var_name]
            if default_val is not None:
                return default_val
            raise ValueError(f"Missing required environment variable '{var_name}' in configuration.")

        return _ENV_VAR_RE.sub(_replace, data)
    return data


class GeneralConfig(BaseModel):
    """Global reporting and history storage configuration."""

    model_config = ConfigDict(extra="forbid")

    output_dir: str = "./reports"
    generate_pdf: bool = False
    generate_json: bool = False
    generate_sarif: bool = False
    save_history: bool = False
    history_db: str = "./reports/aegis_history.db"


class NetworkConfig(BaseModel):
    """Network and TCP port scanner configuration."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    targets: list[str] = Field(default_factory=lambda: ["127.0.0.1"])
    ports: list[int | str] = Field(default_factory=list)
    timeout: float = Field(default=1.5, ge=0.1, le=30.0)
    max_workers: int = Field(default=50, ge=1, le=500)


def _default_tls_ports() -> list[int | str]:
    return [443, 8443, 8006, 2376]


class TlsConfig(BaseModel):
    """TLS/SSL certificate and protocol scanner configuration."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    targets: list[str] = Field(default_factory=lambda: ["127.0.0.1"])
    ports: list[int | str] = Field(default_factory=_default_tls_ports)
    timeout: float = Field(default=2.0, ge=0.1, le=30.0)
    max_workers: int = Field(default=20, ge=1, le=200)
    warn_days: int = Field(default=30, ge=1)
    critical_days: int = Field(default=14, ge=0)


class HttpAuditConfig(BaseModel):
    """HTTP security headers and exposure auditor configuration."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    urls: list[str] = Field(default_factory=list)
    timeout: float = Field(default=5.0, ge=0.5, le=60.0)
    verify_ssl: bool = True
    check_sensitive_paths: bool = False
    sensitive_paths: list[str] = Field(default_factory=lambda: ["/.env", "/.git/HEAD", "/metrics"])


class DockerConfig(BaseModel):
    """Docker daemon, container, and image auditor configuration."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    socket_url: str = ""
    include_stopped: bool = False
    max_image_age_days: int = Field(default=90, ge=1)


class ProxmoxConfig(BaseModel):
    """Proxmox VE API auditor configuration."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    host: str = ""
    port: int = Field(default=8006, ge=1, le=65535)
    user: str = ""
    token_name: str = ""
    token_value: str = ""
    verify_ssl: bool = False


class HostAuditConfig(BaseModel):
    """Host and SSH daemon hardening auditor configuration."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    sshd_config_path: str = "/etc/ssh/sshd_config"
    check_permissions: bool = True
    check_firewall: bool = True
    sensitive_files: list[str] = Field(default_factory=lambda: ["/etc/shadow"])


class WebhookTargetConfig(BaseModel):
    """Single webhook notification destination."""

    model_config = ConfigDict(extra="forbid")

    provider: Literal["discord", "slack", "ntfy", "generic"] = "generic"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)


class NotificationsConfig(BaseModel):
    """Post-scan webhook notification settings."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    min_severity: str = "HIGH"
    timeout: float = Field(default=5.0, ge=1.0, le=30.0)
    webhooks: list[WebhookTargetConfig] = Field(default_factory=list)


class SuppressionConfig(BaseModel):
    """Single suppression policy rule."""

    model_config = ConfigDict(extra="forbid")

    reason: str
    category: str | None = None
    target: str | None = None
    title: str | None = None
    fix_id: str | None = None
    rule_id: str | None = None
    expires: str | None = None


class AegisConfig(BaseModel):
    """Root validated AegisInfra configuration model."""

    model_config = ConfigDict(extra="forbid")

    general: GeneralConfig = Field(default_factory=GeneralConfig)
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    tls: TlsConfig = Field(default_factory=TlsConfig)
    http: HttpAuditConfig = Field(default_factory=HttpAuditConfig)
    docker: DockerConfig = Field(default_factory=DockerConfig)
    proxmox: ProxmoxConfig = Field(default_factory=ProxmoxConfig)
    host: HostAuditConfig = Field(default_factory=HostAuditConfig)
    notifications: NotificationsConfig = Field(default_factory=NotificationsConfig)
    suppressions: list[SuppressionConfig] = Field(default_factory=list)
    plugins_dir: str | None = None


def validate_config_dict(raw: dict[str, Any]) -> AegisConfig:
    """Interpolate environment variables and validate raw config mapping."""
    expanded = interpolate_env_vars(raw)
    return AegisConfig.model_validate(expanded)


def load_validated_config(config_path: Path) -> AegisConfig:
    """Load a YAML configuration file and return a validated AegisConfig."""
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"Configuration '{config_path}' must be a YAML mapping.")
    return validate_config_dict(raw)
