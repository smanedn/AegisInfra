# Changelog

All notable changes to **AegisInfra** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-18

### Added
- **Pydantic v2 Config Validation & Secret Interpolation (`config_schema.py`, `main.py validate-config`)**: Strict validation of `config.yaml` with `${ENV_VAR}` and `${ENV_VAR:-default}` interpolation so API tokens and webhook secrets do not need to be stored in plaintext on disk.
- **Modular Scanner Registry & Plugin Loader (`scanner/registry.py`)**: Dynamic scanner registration with `--only` / `--skip` CLI filters and local `plugins_dir` loading.
- **Host & SSH Hardening Auditor (`scanner/host_audit.py`)**: Parses `sshd_config` and `Include` drop-ins (`PermitEmptyPasswords`, `PermitRootLogin`, `PasswordAuthentication`, `X11Forwarding`, `MaxAuthTries`), sensitive POSIX file permissions, and UFW firewall status.
- **HTTP Security Headers & Exposure Auditor (`scanner/http_audit.py`)**: Checks HTTP → HTTPS redirects, HSTS, CSP, `X-Content-Type-Options`, `X-Frame-Options`, version disclosure, cookie attributes (`Secure`/`HttpOnly`/`SameSite`), and optional sensitive path exposure (`/.env`, `/.git/HEAD`, `/metrics`).
- **Stable Rule IDs & Compliance Mapping (`scanner/standards.py`)**: Assigns deterministic rule IDs (`NET-*`, `TLS-*`, `HTTP-*`, `DOC-*`, `PVE-*`, `HOST-*`) and maps findings to CIS Benchmark and OWASP Top 10 2021 controls across HTML, JSON v2.0, and SARIF 2.1.0 outputs, plus `rule_id` matching in `suppressions`.
- **Local SQLite History Store (`storage/history.py`, `main.py history`, `--save-history`, `--baseline latest`)**: Tracks audit runs and security scores over time with automatic baseline comparison.
- **Webhook Notifications (`notifier/webhook.py`, `--notify`, `--dry-run-notify`)**: Sends severity-gated alerts to Discord, Slack, ntfy, and generic JSON endpoints with URL token redaction.
- **HTML Dashboard v2 & Extended Remediations (`reporter/template.html`, `remediator/fixer.py`)**: Added Light/Dark mode toggle, inline SVG category breakdown & trend sparkline, compliance badges, and non-destructive `99-aegis-ssh-hardening.conf` / `aegis-security-headers.conf` remediation generators.

### Changed
- Upgraded JSON report `schema_version` from `"1.0"` to `"2.0"` (with `compliance_summary`, `rule_id`, and `standards`; `diff` remains backwards-compatible with v1.0).
- Added explicit `pydantic>=2.5.3` dependency in `requirements.txt` and `pyproject.toml`.

## [1.1.0] - 2026-12-13

### Added
- **TLS/SSL Auditor (`scanner/tls_audit.py`)**: Pure-stdlib auditing for expired/expiring certificates, untrusted/self-signed chains, and deprecated TLS protocols (`SSLv3`, `TLSv1`, `TLSv1.1`).
- **Advanced Docker Hardening (`scanner/docker_audit.py`, `remediator/fixer.py`)**: Added checks for dangerous Linux capabilities (`SYS_ADMIN`, `SYS_PTRACE`, etc.), plaintext secret environment variable names, missing `no-new-privileges`, and unbounded container memory, with Compose override remediation support.
- **Suppression Rules (`models.py`, `reporter/generator.py`, `reporter/template.html`)**: Configurable `suppressions` in `config.yaml` with `category`, `target` glob, `title`, `fix_id`, `reason`, and `expires` date, excluded from security score and `--fail-on` gates while remaining auditable in HTML/JSON/SARIF outputs.
- **Drift Detection (`reporter/diff.py`, `main.py diff`, `--baseline`)**: Compare historical JSON reports via `python main.py diff <old.json> <new.json>` or `scan --baseline <old.json>` to highlight new/resolved findings and score deltas.
- **Machine-Readable JSON & SARIF 2.1.0 Exports (`--json`, `--sarif`)** and **CI Policy Gate (`--fail-on`)**: Export structured JSON and GitHub Code Scanning SARIF 2.1.0 reports, and fail CI builds (`exit 2`) when unfixed active findings meet or exceed a severity threshold.
- **Static Analysis CI**: Added `ruff` and `mypy` configuration and GitHub Actions CI checks.

### Fixed
- Added missing `MEDIUM` port classification rule for port `9090` and hardened network port parsing against invalid entries.
- Fixed Proxmox `firewall=0` key duplication during guest interface remediation and redacted API token secrets from remediation error logs.
- Fixed Docker Compose wildcard port override generation and scoped `FIXED` status badges strictly to services included in the override.

## [1.0.0] - 2026-11-19

### Added
- **Network & Port Scanner (`scanner/network.py`)**: Concurrent TCP port scanning across IPs/CIDR ranges with non-intrusive socket banner grabbing and risk-based severity classification (`CRITICAL`–`INFO`).
- **Docker Security Auditor (`scanner/docker_audit.py`)**: Audits privileged containers, sensitive host bind mounts (`/var/run/docker.sock`, `/`, `/etc`, `/root`), `0.0.0.0` port bindings, `host` network/PID namespaces, `root` user execution, outdated images, and `:latest` tags.
- **Proxmox VE Auditor (`scanner/proxmox_audit.py`)**: API-token authenticated auditing for Datacenter/Node/VM/LXC firewalls, privileged LXC containers (`unprivileged=0`), risky LXC features (`nesting=1`, `keyctl=1`), and API tokens without privilege separation (`privsep=0`).
- **Interactive HTML & Optional PDF Reporting (`reporter/`)**:
  - Self-contained offline HTML dashboard with embedded SVG emblem, before/after Security Score (`0–100`), KPI cards, severity/category/keyword filtering, and copyable remediation snippets.
  - Optional PDF export via WeasyPrint with graceful fallback to HTML-only when system GTK/Pango libraries are unavailable.
- **Interactive & CLI Auto-Remediation (`remediator/fixer.py`)**:
  - Post-report interactive menu (`[A]` Fix all, `[S]` Select specific, `[N]` Skip) plus `--fix` and `--dry-run` flags.
  - Safe, reversible handlers for `config.yaml` permissions (`chmod 600` / `icacls`), non-destructive `docker-compose.override.yml` generation, dangling image pruning, and Proxmox firewall enablement via API.
  - Automatic HTML/PDF report regeneration after applying fixes.
- **Unified Launcher & Windows One-Click Execution (`start.py`, `AegisInfra.bat`)**:
  - Automatic `config.yaml` initialization, environment/security self-checks, `pytest` execution, live scan, and automatic browser opening.
- **Verification & Test Suite (`healthcheck.py`, `tests/`)**:
  - Standalone `healthcheck.py` runner with mocked E2E XSS escaping verification and `pytest` unit tests across all core modules.
- **Packaging & CLI Versioning**: Added `LICENSE` (MIT), `pyproject.toml`, `__version__ = "1.0.0"`, and `--version` / `-V` flags on `main.py` and `start.py`.
