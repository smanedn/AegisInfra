"""AegisInfra CLI entry point."""

from __future__ import annotations

import json
import os
import shutil
import socket
import stat
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import typer
import yaml
from pydantic import ValidationError
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from config_schema import validate_config_dict
from models import AuditReport, Finding, Severity, __version__, apply_suppressions
from notifier import send_notifications
from remediator import get_fixable_findings, run_remediation
from reporter import (
    ReportDiff,
    build_json_payload,
    count_unfixed_at_or_above,
    diff_report_files,
    diff_reports,
    generate_json_report,
    generate_report,
    generate_sarif_report,
    load_json_report,
)
from scanner import (
    ScannerRegistry,
    build_default_registry,
    run_docker_audit,
    run_host_audit,
    run_http_audit,
    run_network_scan,
    run_proxmox_audit,
    run_tls_audit,
)
from scanner.standards import enrich_findings
from storage import HistoryStore

app = typer.Typer(
    name="aegisinfra",
    help="AegisInfra — Security auditing CLI for self-hosted infrastructure, Docker, and Proxmox VE.",
    add_completion=False,
    pretty_exceptions_show_locals=False,
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"AegisInfra v{__version__}")
        raise typer.Exit()


@app.callback()
def _cli_root(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show the AegisInfra version and exit.",
    ),
) -> None:
    """AegisInfra CLI root options."""

_SEVERITY_STYLES: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "bold orange1",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "bold blue",
    Severity.INFO: "dim white",
}

_SEVERITY_BADGES: dict[Severity, str] = {
    Severity.CRITICAL: "[bold white on red] CRITICAL [/bold white on red]",
    Severity.HIGH: "[bold white on dark_orange]   HIGH   [/bold white on dark_orange]",
    Severity.MEDIUM: "[bold black on yellow]  MEDIUM  [/bold black on yellow]",
    Severity.LOW: "[bold white on blue]   LOW    [/bold white on blue]",
    Severity.INFO: "[bold white on bright_black]   INFO   [/bold white on bright_black]",
}


def _check_config_permissions(config_path: Path) -> None:
    """Warn on POSIX systems if the config file has overly permissive permissions."""
    if os.name == "nt":
        return
    try:
        mode = stat.S_IMODE(config_path.stat().st_mode)
    except OSError:
        return
    if mode not in (0o600, 0o640, 0o400, 0o440):
        console.print(
            f"[yellow]Warning: '{config_path}' has overly permissive file permissions "
            f"({oct(mode)}). Run 'chmod 600 {config_path}' to protect API tokens.[/yellow]"
        )


def _load_config(config_path: Path) -> dict[str, Any]:
    """Load and validate YAML configuration."""
    if not config_path.exists():
        console.print(
            f"[red]Error: Configuration file '{config_path}' not found.[/red]\n"
            "Run [bold]python main.py init-config[/bold] to create one from config.example.yaml."
        )
        raise typer.Exit(code=1)

    _check_config_permissions(config_path)

    try:
        data = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        problem = getattr(exc, "problem", None) or "invalid YAML syntax"
        console.print(f"[red]Error: Failed to parse YAML config '{config_path}' ({problem}).[/red]")
        raise typer.Exit(code=1) from None

    if not isinstance(data, dict):
        console.print(f"[red]Error: Configuration '{config_path}' must be a YAML mapping.[/red]")
        raise typer.Exit(code=1)

    try:
        validated = validate_config_dict(data)
    except ValidationError as exc:
        console.print(f"[red]Error: Invalid configuration in '{config_path}':[/red]")
        for err in exc.errors():
            loc = ".".join(str(part) for part in err.get("loc", ()))
            console.print(f"  • [bold]{loc}[/bold]: {err.get('msg')}")
        raise typer.Exit(code=1) from None
    except ValueError as exc:
        console.print(f"[red]Error: Configuration error in '{config_path}': {exc}[/red]")
        raise typer.Exit(code=1) from None

    return validated.model_dump()


def _build_cli_registry() -> ScannerRegistry:
    """Build the scanner registry bound to main module scanner callables."""
    return build_default_registry(
        runners={
            "network": run_network_scan,
            "tls": run_tls_audit,
            "http": run_http_audit,
            "docker": run_docker_audit,
            "proxmox": run_proxmox_audit,
            "host": run_host_audit,
        }
    )


def _render_terminal_summary(report: AuditReport) -> None:
    """Display severity counts and findings table in the terminal."""
    counts = report.summary()

    summary_table = Table(title="Severity Summary", show_header=True, header_style="bold")
    for sev in Severity:
        summary_table.add_column(sev.value, justify="center", style=_SEVERITY_STYLES[sev])
    summary_table.add_row(*(str(counts[sev.value]) for sev in Severity))
    console.print()
    console.print(summary_table)

    sorted_findings = report.sorted_findings()
    if not sorted_findings:
        console.print("\n[bold green]No security findings detected across enabled modules.[/bold green]")
        return

    findings_table = Table(
        title=f"Audit Findings ({len(sorted_findings)} total)",
        show_lines=True,
        header_style="bold cyan",
    )
    findings_table.add_column("Severity", width=10, no_wrap=True)
    findings_table.add_column("Category", width=10, no_wrap=True)
    findings_table.add_column("Target", max_width=28)
    findings_table.add_column("Title", max_width=38)
    findings_table.add_column("Remediation", max_width=46)

    for finding in sorted_findings:
        badge = _SEVERITY_BADGES.get(finding.severity, finding.severity.value)
        findings_table.add_row(
            badge,
            finding.category,
            finding.target,
            finding.title,
            finding.remediation,
        )

    console.print()
    console.print(findings_table)


@app.command("init-config")
def init_config() -> None:
    """Copy config.example.yaml to config.yaml if it does not already exist."""
    base_dir = Path(__file__).resolve().parent
    example_path = base_dir / "config.example.yaml"
    target_path = Path("config.yaml")

    if target_path.exists():
        console.print(f"[yellow]'{target_path}' already exists. Skipping copy to avoid overwriting.[/yellow]")
        raise typer.Exit(code=0)

    if not example_path.exists():
        console.print(f"[red]Error: Template '{example_path}' was not found.[/red]")
        raise typer.Exit(code=1)

    shutil.copy2(example_path, target_path)
    console.print(
        f"[bold green]Created '{target_path}' from '{example_path.name}'.[/bold green]\n"
        "Edit [bold]config.yaml[/bold] with your targets and credentials, then run: "
        "[bold cyan]python main.py scan[/bold cyan]"
    )


@app.command("validate-config")
def validate_config_command(
    config: Path = typer.Option(
        Path("config.yaml"),
        "--config",
        "-c",
        help="Path to the YAML configuration file to validate.",
    ),
) -> None:
    """Validate config.yaml schema, types, and environment variable interpolation."""
    cfg = _load_config(config)
    registry = _build_cli_registry()
    if cfg.get("plugins_dir"):
        registry.load_local_plugins(str(cfg["plugins_dir"]))
    enabled = [spec.key for spec in registry.list_specs() if (cfg.get(spec.key) or {}).get("enabled")]
    console.print(
        f"[bold green]Configuration '{config}' is valid.[/bold green] "
        f"Enabled scanner(s): {', '.join(enabled) if enabled else 'none'}."
    )


@app.command("history")
def history_command(
    db: Path = typer.Option(
        Path("./reports/aegis_history.db"),
        "--db",
        help="Path to the AegisInfra SQLite history database.",
    ),
    limit: int = typer.Option(10, "--limit", "-n", help="Maximum number of runs to show."),
    host: str | None = typer.Option(None, "--host", help="Filter runs by hostname."),
) -> None:
    """Display historical audit runs and security score trends from SQLite."""
    if not db.exists():
        console.print(f"[yellow]No history database found at '{db}'. Run 'scan --save-history' first.[/yellow]")
        raise typer.Exit(code=0)

    store = HistoryStore(db)
    runs = store.list_runs(limit=limit, hostname=host)
    if not runs:
        console.print("[yellow]No audit runs recorded in history yet.[/yellow]")
        raise typer.Exit(code=0)

    table = Table(title=f"Audit History ({len(runs)} runs)", show_lines=True, header_style="bold cyan")
    table.add_column("ID", width=5, justify="right")
    table.add_column("Timestamp", width=22)
    table.add_column("Hostname", max_width=24)
    table.add_column("Score", width=8, justify="center")
    table.add_column("Crit/High", width=10, justify="center")
    table.add_column("Total", width=7, justify="right")

    for run in runs:
        crit_high = f"{run['critical']}/{run['high']}"
        table.add_row(
            str(run["id"]),
            str(run["timestamp"]),
            str(run["hostname"]),
            f"{run['score']}/100",
            crit_high,
            str(run["total_findings"]),
        )
    console.print(table)


def _parse_severity_threshold(value: str | None) -> Severity | None:
    """Validate and parse a --fail-on severity threshold string."""
    if value is None or not value.strip():
        return None
    normalized = value.strip().upper()
    try:
        return Severity(normalized)
    except ValueError:
        valid = ", ".join(sev.value for sev in Severity)
        console.print(f"[red]Error: Invalid --fail-on severity '{value}'. Valid options: {valid}.[/red]")
        raise typer.Exit(code=1) from None


def _write_reports(
    report: AuditReport,
    output_dir: Path,
    export_pdf: bool,
    export_json: bool,
    export_sarif: bool = False,
    score_history: list[dict[str, Any]] | None = None,
    updated: bool = False,
) -> Path:
    """Write HTML and optional PDF/JSON/SARIF reports and log their paths."""
    html_path, pdf_path = generate_report(
        report=report,
        output_dir=output_dir,
        generate_pdf=export_pdf,
        console=console,
        score_history=score_history,
    )
    prefix = "Updated " if updated else ""
    console.print()
    console.print(f"[bold green]{prefix}HTML report saved:[/bold green] {html_path.resolve()}")
    if pdf_path is not None:
        console.print(f"[bold green]{prefix}PDF report saved:[/bold green]  {pdf_path.resolve()}")
    stamp = html_path.stem.removeprefix("aegis_report_")
    if export_json:
        json_path = generate_json_report(report=report, output_dir=output_dir, stamp=stamp)
        console.print(f"[bold green]{prefix}JSON report saved:[/bold green] {json_path.resolve()}")
    if export_sarif:
        sarif_path = generate_sarif_report(report=report, output_dir=output_dir, stamp=stamp)
        console.print(f"[bold green]{prefix}SARIF report saved:[/bold green] {sarif_path.resolve()}")
    return html_path


def _render_diff_summary(drift: ReportDiff) -> None:
    """Render a Rich drift comparison summary between baseline and current reports."""
    delta_str = "N/A"
    if drift.score_delta is not None:
        if drift.score_delta > 0:
            delta_str = f"[bold green]+{drift.score_delta}[/bold green]"
        elif drift.score_delta < 0:
            delta_str = f"[bold red]{drift.score_delta}[/bold red]"
        else:
            delta_str = "0"

    score_info = (
        f"{drift.baseline_score} -> {drift.current_score} (delta: {delta_str})"
        if drift.baseline_score is not None and drift.current_score is not None
        else delta_str
    )

    console.print()
    console.print(
        Panel.fit(
            f"[bold cyan]Drift Detection Summary[/bold cyan]\n"
            f"Baseline: [white]{drift.baseline_hostname}[/white] ({drift.baseline_timestamp})\n"
            f"Current:  [white]{drift.current_hostname}[/white] ({drift.current_timestamp})\n"
            f"Score:    {score_info}  •  "
            f"[red]New: {len(drift.new_findings)}[/red]  •  "
            f"[green]Resolved: {len(drift.resolved_findings)}[/green]  •  "
            f"[dim]Unchanged: {len(drift.unchanged_findings)}[/dim]",
            border_style="cyan",
        )
    )

    for heading, color, items in (
        ("New Findings", "red", drift.new_findings),
        ("Resolved Findings", "green", drift.resolved_findings),
    ):
        if not items:
            continue
        table = Table(title=f"{heading} ({len(items)})", show_lines=True, header_style=f"bold {color}")
        table.add_column("Severity", width=10)
        table.add_column("Category", width=10)
        table.add_column("Target", max_width=28)
        table.add_column("Title", max_width=46)
        for item in items:
            table.add_row(
                str(item.get("severity") or ""),
                str(item.get("category") or ""),
                str(item.get("target") or ""),
                str(item.get("title") or ""),
            )
        console.print(table)


@app.command("diff")
def diff_command(
    baseline: Path = typer.Argument(..., help="Path to the older/baseline AegisInfra JSON report."),
    current: Path = typer.Argument(..., help="Path to the newer/current AegisInfra JSON report."),
    json_out: Path | None = typer.Option(
        None,
        "--json-out",
        help="Optional path to write the drift diff result as JSON.",
    ),
) -> None:
    """Compare two AegisInfra JSON reports to identify new and resolved findings."""
    for label, path in (("Baseline", baseline), ("Current", current)):
        if not path.exists():
            console.print(f"[red]Error: {label} report '{path}' not found.[/red]")
            raise typer.Exit(code=1)

    try:
        drift = diff_report_files(baseline, current)
    except Exception as exc:
        console.print(f"[red]Error: Failed to compare reports ({exc}).[/red]")
        raise typer.Exit(code=1) from None

    _render_diff_summary(drift)

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(drift.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
        console.print(f"\n[bold green]Diff JSON saved:[/bold green] {json_out.resolve()}")


def _prompt_interactive_remediation(
    report: AuditReport,
    cfg: dict[str, Any],
    config_path: Path,
    output_dir: Path,
    export_pdf: bool,
    export_json: bool,
    export_sarif: bool,
    score_history: list[dict[str, Any]] | None,
    html_path: Path,
) -> Path:
    """Display an interactive fix menu after report generation and regenerate report if fixes run."""
    fixable = get_fixable_findings(report)
    if not fixable:
        return html_path

    menu_table = Table(
        title=f"Available Safe Remediations ({len(fixable)})",
        show_lines=True,
        header_style="bold cyan",
    )
    menu_table.add_column("#", width=4, justify="right", style="bold")
    menu_table.add_column("Severity", width=12, no_wrap=True)
    menu_table.add_column("Target", max_width=28)
    menu_table.add_column("Proposed Safe Fix", max_width=52)

    for idx, item in enumerate(fixable, start=1):
        badge = _SEVERITY_BADGES.get(item.severity, item.severity.value)
        menu_table.add_row(
            str(idx),
            badge,
            item.target,
            item.fix_description or item.remediation,
        )

    console.print()
    console.print(menu_table)
    console.print(
        "\n[bold][A][/bold] Fix all safe issues automatically\n"
        "[bold][S][/bold] Select specific issues to fix (e.g. 1,3)\n"
        "[bold][N][/bold] Skip fixes and open report"
    )

    choice = typer.prompt("Choose an option [A/S/N]", default="N").strip().upper()
    if choice not in ("A", "S"):
        return html_path

    selected: list[Finding] = fixable
    if choice == "S":
        raw_indices = typer.prompt("Enter issue numbers separated by commas (e.g. 1,3)", default="").strip()
        chosen_indices: list[int] = []
        for token in raw_indices.split(","):
            token = token.strip()
            if token.isdigit():
                num = int(token)
                if 1 <= num <= len(fixable) and num not in chosen_indices:
                    chosen_indices.append(num)
        if not chosen_indices:
            console.print("[yellow]No valid issue numbers selected; skipping remediation.[/yellow]")
            return html_path
        selected = [fixable[i - 1] for i in chosen_indices]

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=True,
    ) as progress:
        task_id = progress.add_task(f"Applying {len(selected)} selected remediation(s)...", total=None)
        try:
            run_remediation(
                report=report,
                config=cfg,
                config_path=config_path,
                output_dir=output_dir,
                dry_run=False,
                selected_findings=selected,
                auto_approve=True,
                console=console,
            )
        finally:
            progress.remove_task(task_id)

    return _write_reports(
        report=report,
        output_dir=output_dir,
        export_pdf=export_pdf,
        export_json=export_json,
        export_sarif=export_sarif,
        score_history=score_history,
        updated=True,
    )


@app.command("scan")
def scan(
    config: Path = typer.Option(
        Path("config.yaml"),
        "--config",
        "-c",
        help="Path to the YAML configuration file.",
    ),
    pdf: bool = typer.Option(
        False,
        "--pdf",
        help="Export a PDF report alongside the standalone HTML report.",
    ),
    json_report: bool = typer.Option(
        False,
        "--json",
        help="Export a machine-readable JSON report alongside the HTML report.",
    ),
    sarif_report: bool = typer.Option(
        False,
        "--sarif",
        help="Export a SARIF 2.1.0 report alongside the HTML report.",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Override output directory for generated reports.",
    ),
    only: str | None = typer.Option(
        None,
        "--only",
        help="Comma-separated scanner keys to run (e.g., network,tls,docker).",
    ),
    skip: str | None = typer.Option(
        None,
        "--skip",
        help="Comma-separated scanner keys to skip (e.g., proxmox,host).",
    ),
    fix: bool = typer.Option(
        False,
        "--fix",
        help="Interactively review and apply safe automated fixes for detected issues.",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Preview safe remediation commands/API calls without making changes.",
    ),
    non_interactive: bool = typer.Option(
        False,
        "--non-interactive",
        help="Skip the interactive remediation menu after report generation.",
    ),
    fail_on: str | None = typer.Option(
        None,
        "--fail-on",
        help="Exit with code 2 if any unfixed finding meets or exceeds this severity "
        "(CRITICAL, HIGH, MEDIUM, LOW, INFO).",
    ),
    baseline: str | None = typer.Option(
        None,
        "--baseline",
        help="Compare results against a baseline JSON report path or 'latest' from history.",
    ),
    save_history: bool = typer.Option(
        False,
        "--save-history",
        help="Save scan snapshot to the local SQLite history database.",
    ),
    notify: bool = typer.Option(
        False,
        "--notify",
        help="Dispatch configured webhook notifications when findings meet min_severity.",
    ),
    dry_run_notify: bool = typer.Option(
        False,
        "--dry-run-notify",
        help="Preview webhook notification payloads without sending HTTP requests.",
    ),
) -> Path:
    """Run enabled security audit modules and generate HTML/PDF/JSON/SARIF reports."""
    threshold = _parse_severity_threshold(fail_on)
    cfg = _load_config(config)
    general_cfg = cfg.get("general") or {}
    output_dir = output or Path(str(general_cfg.get("output_dir") or "./reports"))
    export_pdf = pdf or bool(general_cfg.get("generate_pdf", False))
    export_json = json_report or bool(general_cfg.get("generate_json", False))
    export_sarif = sarif_report or bool(general_cfg.get("generate_sarif", False))
    should_save_history = save_history or bool(general_cfg.get("save_history", False))
    history_db = Path(str(general_cfg.get("history_db") or (output_dir / "aegis_history.db")))

    hostname = socket.gethostname()
    timestamp = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

    baseline_data: dict[str, Any] | None = None
    if baseline is not None and str(baseline).strip():
        baseline_str = str(baseline).strip()
        if baseline_str.lower() == "latest":
            if history_db.exists():
                baseline_data = HistoryStore(history_db).get_latest_payload(hostname=hostname)
            if baseline_data is None:
                console.print(
                    f"[yellow]Notice: No prior history found for '{hostname}'; baseline diff skipped.[/yellow]"
                )
        else:
            baseline_path = Path(baseline_str)
            if not baseline_path.exists():
                console.print(f"[red]Error: Baseline report '{baseline_path}' not found.[/red]")
                raise typer.Exit(code=1)
            try:
                baseline_data = load_json_report(baseline_path)
            except Exception as exc:
                console.print(f"[red]Error: Invalid baseline report '{baseline_path}' ({exc}).[/red]")
                raise typer.Exit(code=1) from None

    registry = _build_cli_registry()
    if cfg.get("plugins_dir"):
        loaded_plugins = registry.load_local_plugins(str(cfg["plugins_dir"]))
        if loaded_plugins:
            console.print(f"[dim]Loaded plugin(s): {', '.join(loaded_plugins)}[/dim]")

    only_list = [tok.strip() for tok in only.split(",") if tok.strip()] if only else None
    skip_list = [tok.strip() for tok in skip.split(",") if tok.strip()] if skip else None
    try:
        selected_specs = registry.resolve(only=only_list, skip=skip_list)
    except ValueError as exc:
        console.print(f"[red]Error: {exc}[/red]")
        raise typer.Exit(code=1) from None

    report = AuditReport(timestamp=timestamp, hostname=hostname)

    console.print(
        Panel.fit(
            f"[bold cyan]AEGISINFRA[/bold cyan] [dim]v{__version__} | Infrastructure Security Auditor[/dim]\n"
            f"Target Host: [bold white]{hostname}[/bold white]  •  Config: [bold white]{config}[/bold white]",
            border_style="bright_cyan",
        )
    )

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=True,
    ) as progress:
        for spec in selected_specs:
            module_cfg = cfg.get(spec.key) or {}
            task_id = progress.add_task(f"Running {spec.label}...", total=None)
            try:
                module_findings: list[Finding] = spec.runner(module_cfg, console)
                for item in module_findings:
                    report.add_finding(item)
            except Exception as exc:
                console.print(f"[yellow]Warning: {spec.label} encountered an unexpected error: {exc}[/yellow]")
            finally:
                progress.remove_task(task_id)

    enrich_findings(report.findings)

    raw_suppressions = cfg.get("suppressions") or []
    if isinstance(raw_suppressions, list) and raw_suppressions:
        suppressed_count, sup_warnings = apply_suppressions(report, raw_suppressions)
        for warn in sup_warnings:
            console.print(f"[yellow]Warning: {warn}[/yellow]")
        if suppressed_count:
            console.print(f"[dim]Applied suppression policy to {suppressed_count} finding(s).[/dim]")

    _render_terminal_summary(report)

    score_history: list[dict[str, Any]] = []
    if history_db.exists():
        score_history = HistoryStore(history_db).get_score_trend(hostname=hostname, limit=9)
    if should_save_history:
        current_payload = build_json_payload(report)
        score_history = [*score_history, {"timestamp": timestamp, "score": current_payload["score"]["current"]}]

    html_path = _write_reports(
        report=report,
        output_dir=output_dir,
        export_pdf=export_pdf,
        export_json=export_json,
        export_sarif=export_sarif,
        score_history=score_history,
        updated=False,
    )

    is_interactive = (
        sys.stdin is not None
        and sys.stdin.isatty()
        and not os.environ.get("CI")
        and not non_interactive
    )

    if fix or dry_run:
        run_remediation(
            report=report,
            config=cfg,
            config_path=config,
            output_dir=output_dir,
            dry_run=dry_run,
            console=console,
        )
        html_path = _write_reports(
            report=report,
            output_dir=output_dir,
            export_pdf=export_pdf,
            export_json=export_json,
            export_sarif=export_sarif,
            score_history=score_history,
            updated=True,
        )
    elif is_interactive:
        html_path = _prompt_interactive_remediation(
            report=report,
            cfg=cfg,
            config_path=config,
            output_dir=output_dir,
            export_pdf=export_pdf,
            export_json=export_json,
            export_sarif=export_sarif,
            score_history=score_history,
            html_path=html_path,
        )

    final_payload = build_json_payload(report)
    if should_save_history:
        row_id = HistoryStore(history_db).save_run(final_payload)
        console.print(f"[dim]Saved audit snapshot #{row_id} to '{history_db}'.[/dim]")

    if baseline_data is not None:
        drift = diff_reports(baseline_data, final_payload)
        _render_diff_summary(drift)

    notify_cfg = cfg.get("notifications") or {}
    if notify or dry_run_notify or notify_cfg.get("enabled", False):
        send_notifications(
            report=report,
            json_payload=final_payload,
            notify_cfg=notify_cfg,
            dry_run=dry_run_notify,
            console=console,
        )

    if threshold is not None:
        breaching = count_unfixed_at_or_above(report, threshold)
        if breaching > 0:
            console.print(
                f"\n[bold red]Policy gate failed:[/bold red] {breaching} unfixed finding(s) "
                f"at or above {threshold.value} severity."
            )
            raise typer.Exit(code=2)

    return html_path


if __name__ == "__main__":
    app()
