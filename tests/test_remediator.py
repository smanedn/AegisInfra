"""Unit tests for remediator/fixer.py."""

from pathlib import Path
from unittest.mock import MagicMock, patch

import yaml
from rich.console import Console

from models import AuditReport, Finding, Severity
from remediator.fixer import _enable_firewall_in_net_config, run_remediation
from reporter.generator import generate_report


def _sample_report() -> AuditReport:
    report = AuditReport(timestamp="2026-01-01 00:00:00 UTC", hostname="test-node")
    report.add_finding(
        Finding(
            category="Docker",
            target="web-app",
            title="Wildcard Port",
            description="0.0.0.0:8080->80/tcp",
            severity=Severity.MEDIUM,
            remediation="Bind to 127.0.0.1",
            fix_id="docker.wildcard_port",
            fix_description="Generate docker-compose.override.yml",
        )
    )
    report.add_finding(
        Finding(
            category="Docker",
            target="old-img:latest",
            title="Outdated Image",
            description="Built 120 days ago",
            severity=Severity.LOW,
            remediation="Prune or rebuild",
            fix_id="docker.prune_images",
            fix_description="Prune dangling images",
        )
    )
    report.add_finding(
        Finding(
            category="Proxmox",
            target="Datacenter",
            title="Datacenter Firewall Disabled",
            description="Disabled",
            severity=Severity.MEDIUM,
            remediation="Enable firewall",
            fix_id="proxmox.cluster_firewall",
            fix_description="Enable Datacenter firewall",
        )
    )
    report.add_finding(
        Finding(
            category="Proxmox",
            target="lxc/100 (ct1) [net0]",
            title="LXC Network Interface Firewall Disabled",
            description="Missing firewall=1",
            severity=Severity.MEDIUM,
            remediation="Enable firewall=1",
            fix_id="proxmox.guest_firewall",
            fix_description="Enable firewall=1 on net0",
        )
    )
    return report


def test_remediation_dry_run_makes_no_changes(tmp_path: Path) -> None:
    report = _sample_report()
    cfg = {"general": {"output_dir": str(tmp_path)}, "docker": {}, "proxmox": {}}

    with (
        patch("remediator.fixer.typer.confirm") as mock_confirm,
        patch("docker.DockerClient") as mock_docker,
        patch("proxmoxer.ProxmoxAPI") as mock_proxmox,
    ):
        logs = run_remediation(
            report=report,
            config=cfg,
            output_dir=tmp_path,
            dry_run=True,
            console=Console(quiet=True),
        )

    assert len(logs) == 4
    assert all(log.status == "DRY_RUN" for log in logs)
    assert not (tmp_path / "docker-compose.override.yml").exists()
    mock_confirm.assert_not_called()
    mock_docker.assert_not_called()
    mock_proxmox.assert_not_called()


def test_remediation_skips_when_user_declines(tmp_path: Path) -> None:
    report = _sample_report()
    cfg = {"general": {"output_dir": str(tmp_path)}, "docker": {}, "proxmox": {}}

    with (
        patch("remediator.fixer.typer.confirm", return_value=False),
        patch("docker.DockerClient") as mock_docker,
        patch("proxmoxer.ProxmoxAPI") as mock_proxmox,
    ):
        logs = run_remediation(
            report=report,
            config=cfg,
            output_dir=tmp_path,
            dry_run=False,
            console=Console(quiet=True),
        )

    assert len(logs) == 4
    assert all(log.status == "SKIPPED" for log in logs)
    assert not (tmp_path / "docker-compose.override.yml").exists()
    mock_docker.assert_not_called()
    mock_proxmox.assert_not_called()


def test_remediation_applies_fixes_and_renders_in_report(tmp_path: Path) -> None:
    report = _sample_report()
    cfg = {
        "general": {"output_dir": str(tmp_path)},
        "docker": {"socket_url": "unix:///var/run/docker.sock"},
        "proxmox": {
            "host": "192.0.2.10",
            "port": 8006,
            "user": "audit@pve",
            "token_name": "aegis",
            "token_value": "fake",
            "verify_ssl": False,
        },
    }

    mock_docker_client = MagicMock()
    mock_docker_client.images.prune.return_value = {"SpaceReclaimed": 1024}

    mock_proxmox = MagicMock()
    mock_proxmox.nodes.get.return_value = [{"node": "pve1"}]
    mock_node = MagicMock()
    mock_node.lxc.get.return_value = [{"vmid": 100, "name": "ct1"}]
    mock_node.lxc.return_value.config.get.return_value = {"net0": "name=eth0,bridge=vmbr0"}
    mock_proxmox.nodes.return_value = mock_node

    with (
        patch("remediator.fixer.typer.confirm", return_value=True),
        patch("docker.DockerClient", return_value=mock_docker_client),
        patch("proxmoxer.ProxmoxAPI", return_value=mock_proxmox),
    ):
        logs = run_remediation(
            report=report,
            config=cfg,
            output_dir=tmp_path,
            dry_run=False,
            console=Console(quiet=True),
        )

    assert len(logs) == 4
    assert all(log.status == "APPLIED" for log in logs)
    assert (tmp_path / "docker-compose.override.yml").exists()
    mock_docker_client.images.prune.assert_called_once()
    mock_proxmox.cluster.firewall.options.put.assert_called_once_with(enable=1)
    mock_node.lxc.return_value.config.put.assert_called_once_with(
        net0="name=eth0,bridge=vmbr0,firewall=1"
    )

    html_path, _ = generate_report(report, output_dir=tmp_path, generate_pdf=False, console=Console(quiet=True))
    html = html_path.read_text(encoding="utf-8")
    assert "Applied Remediations" in html
    assert "APPLIED" in html


def test_enable_firewall_in_net_config_replaces_existing_flag() -> None:
    assert _enable_firewall_in_net_config("") == "firewall=1"
    assert _enable_firewall_in_net_config("name=eth0,bridge=vmbr0") == "name=eth0,bridge=vmbr0,firewall=1"
    assert _enable_firewall_in_net_config("name=eth0,firewall=0,bridge=vmbr0") == "name=eth0,firewall=1,bridge=vmbr0"
    assert _enable_firewall_in_net_config("name=eth0,firewall=1,firewall=0") == "name=eth0,firewall=1"


def test_proxmox_remediation_redacts_token_secret_on_error(tmp_path: Path) -> None:
    secret = "super-secret-token-xyz"
    report = AuditReport(timestamp="2026-01-01 00:00:00 UTC", hostname="test-node")
    report.add_finding(
        Finding(
            category="Proxmox",
            target="Datacenter",
            title="Datacenter Firewall Disabled",
            description="Disabled",
            severity=Severity.MEDIUM,
            remediation="Enable firewall",
            fix_id="proxmox.cluster_firewall",
        )
    )
    cfg = {
        "general": {"output_dir": str(tmp_path)},
        "proxmox": {
            "host": "192.0.2.10",
            "port": 8006,
            "user": "audit@pve",
            "token_name": "aegis",
            "token_value": secret,
            "verify_ssl": False,
        },
    }

    mock_proxmox = MagicMock()
    mock_proxmox.cluster.firewall.options.put.side_effect = RuntimeError(f"Auth failed for token {secret}")

    with patch("proxmoxer.ProxmoxAPI", return_value=mock_proxmox):
        logs = run_remediation(
            report=report,
            config=cfg,
            output_dir=tmp_path,
            dry_run=False,
            auto_approve=True,
            console=Console(quiet=True),
        )

    assert len(logs) == 1
    assert logs[0].status == "FAILED"
    assert secret not in logs[0].action
    assert "***REDACTED***" in logs[0].action


def test_docker_compose_override_uses_extracted_ports_and_scopes_fixed_status(tmp_path: Path) -> None:
    report = AuditReport(timestamp="2026-01-01 00:00:00 UTC", hostname="test-node")
    selected = Finding(
        category="Docker",
        target="web-app",
        title="Wildcard Port",
        description=(
            "Container 'web-app' exposes ports on all network interfaces: "
            "0.0.0.0:8080->80/tcp, :::8443->443/tcp."
        ),
        severity=Severity.MEDIUM,
        remediation="Bind to 127.0.0.1",
        fix_id="docker.wildcard_port",
    )
    unselected = Finding(
        category="Docker",
        target="other-app",
        title="Privileged Mode",
        description="Container 'other-app' is running with --privileged=true",
        severity=Severity.CRITICAL,
        remediation="Disable privileged",
        fix_id="docker.privileged",
    )
    report.add_finding(selected)
    report.add_finding(unselected)

    cfg = {"general": {"output_dir": str(tmp_path)}, "docker": {}, "proxmox": {}}
    logs = run_remediation(
        report=report,
        config=cfg,
        output_dir=tmp_path,
        dry_run=False,
        selected_findings=[selected],
        auto_approve=True,
        console=Console(quiet=True),
    )

    assert len(logs) == 1
    override_data = yaml.safe_load((tmp_path / "docker-compose.override.yml").read_text(encoding="utf-8"))
    assert override_data["services"]["web-app"]["ports"] == ["127.0.0.1:8080:80", "127.0.0.1:8443:443"]
    assert "other-app" not in override_data["services"]

    html_path, _ = generate_report(report, output_dir=tmp_path, generate_pdf=False, console=Console(quiet=True))
    html = html_path.read_text(encoding="utf-8")
    assert "Fixed: 1" in html
    assert "Fix Available: 1" in html
