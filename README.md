<p align="center">
  <img src="assets/logo.svg" alt="AegisInfra Logo" width="420" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/CLI-Typer%20%26%20Rich-0f172a?style=for-the-badge" alt="Typer & Rich" />
  <img src="https://img.shields.io/badge/Audits-Network%20%7C%20Docker%20%7C%20Proxmox%20VE-2563eb?style=for-the-badge" alt="Audits" />
  <img src="https://img.shields.io/badge/Reports-Offline%20HTML%20%26%20PDF-0ea5e9?style=for-the-badge" alt="Reports" />
</p>

**AegisInfra** is a production-ready Python CLI security auditing tool designed for self-hosted infrastructures, homelabs, and small server environments. It audits network exposure, Docker daemon/container posture, and Proxmox VE cluster/guest configurations, then outputs a color-coded terminal summary alongside a standalone, offline-ready HTML report (with optional PDF export).

## Features

- **Network & Port Scanner (`scanner/network.py`)**
  - Concurrent TCP port scanning across IP addresses and CIDR subnets (`ThreadPoolExecutor`).
  - Non-intrusive socket banner grabbing to fingerprint exposed services.
  - Risk-based severity classification (e.g., unencrypted Telnet/FTP, unauthenticated Docker `2375`, exposed Redis `6379` vs. plain HTTP/databases vs. informational SSH/HTTPS).
- **TLS/SSL Auditor (`scanner/tls_audit.py`)**
  - Probes exposed TLS ports (`443`, `8443`, `8006`, `2376`) using Python stdlib `ssl`.
  - Flags expired certificates (`CRITICAL`), certificates expiring soon (`HIGH`/`MEDIUM`), deprecated protocols (`SSLv3`, `TLSv1`, `TLSv1.1` → `HIGH`), and self-signed/untrusted certificates (`LOW`).
- **Docker Security Auditor (`scanner/docker_audit.py`)**
  - Detects containers running in `--privileged` mode (`CRITICAL`).
  - Flags sensitive host bind mounts (`HIGH`), dangerous Linux capabilities like `SYS_ADMIN`/`SYS_PTRACE` (`HIGH`), and plaintext secrets in environment variables (`HIGH`, names only).
  - Identifies ports bound to `0.0.0.0` / `::` (`MEDIUM`), `network_mode: host` / `pid_mode: host` (`MEDIUM`), missing `no-new-privileges` (`LOW`), `root` user (`LOW`), outdated images (`LOW`), unbounded memory (`INFO`), and mutable `:latest` tags (`INFO`).
- **Proxmox VE Auditor (`scanner/proxmox_audit.py`)**
  - Authenticates via Proxmox API Tokens (`proxmoxer`).
  - Flags privileged LXC containers (`unprivileged=0` or unset) and risky LXC features (`nesting=1`, `keyctl=1`, etc.) on privileged containers (`HIGH`).
  - Checks if the firewall is disabled at the Datacenter, Node, or individual VM/LXC network interface level (`MEDIUM`).
  - Detects API tokens configured without privilege separation (`privsep=0`) (`MEDIUM`).
- **HTTP Security Auditor (`scanner/http_audit.py`)**
  - Checks HTTP → HTTPS redirects (`MEDIUM`), `Strict-Transport-Security` (`MEDIUM`), `X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy` (`LOW`), server version disclosure (`INFO`), cookie flags (`Secure`, `HttpOnly`, `SameSite`), and optional sensitive path exposure (`/.env`, `/.git/HEAD`, `/metrics`).
- **Host & SSH Hardening Auditor (`scanner/host_audit.py`)**
  - Parses `/etc/ssh/sshd_config` (with `Include` support) for `PermitEmptyPasswords`, `PermitRootLogin`, `PasswordAuthentication`, `X11Forwarding`, and `MaxAuthTries`, plus POSIX file permissions and UFW firewall state.
- **Compliance Mapping, History & Alerts (`scanner/standards.py`, `storage/`, `notifier/`)**
  - Stable rule IDs (`NET-*`, `TLS-*`, `HTTP-*`, `DOC-*`, `PVE-*`, `HOST-*`) mapped to **CIS** and **OWASP Top 10 2021** controls.
  - Local SQLite persistence (`--save-history`, `history`, `--baseline latest`) and webhook alerting for Discord, Slack, ntfy, and generic JSON endpoints (`--notify`, `--dry-run-notify`).
- **Pydantic Config Validation & Scanner Plugin Registry (`config_schema.py`, `scanner/registry.py`)**
  - Validates `config.yaml` with strict schema checks, `${ENV_VAR}` / `${ENV_VAR:-default}` secret interpolation, `--only` / `--skip` filtering, and local plugin loading.
- **Standalone HTML v2, JSON v2.0, SARIF 2.1.0 & Optional PDF Reporting (`reporter/`)**
  - Single-file HTML dashboard with Dark/Light mode toggle, inline SVG category breakdown & trend sparkline, compliance badges, suppression policy support, and drift detection (`diff` / `--baseline`).
  - Machine-readable JSON v2.0 (`--json`) and GitHub Code Scanning SARIF 2.1.0 (`--sarif`) outputs, plus optional PDF export via WeasyPrint.
- **Fault-Tolerant Execution**
  - Unavailable or disabled modules (e.g., Docker not running, Proxmox unreachable, or host timeouts) log a clear warning and allow the remaining audit modules to complete.

---

## Project Structure

```text
AegisInfra/
├── assets/
│   └── logo.svg             # Project SVG emblem & banner
├── AegisInfra.bat           # Windows one-click launcher
├── start.py                 # Unified launcher (auto-setup, checks, tests, & scan)
├── main.py                  # Typer CLI entry point & Rich terminal UI
├── healthcheck.py           # Standalone verification & mocked E2E dry-run
├── models.py                # Severity enum, Finding, SuppressionRule, and AuditReport dataclasses
├── config_schema.py         # Pydantic v2 config schema & ${ENV_VAR} interpolation
├── config.example.yaml      # Example configuration template
├── requirements.txt         # Runtime Python dependencies
├── requirements-dev.txt     # Development & test dependencies (pytest, ruff, mypy)
├── .gitignore
├── README.md
├── scanner/
│   ├── __init__.py
│   ├── registry.py          # Modular scanner registry & local plugin loader
│   ├── standards.py         # Stable rule IDs & CIS/OWASP compliance mapping
│   ├── network.py           # Concurrent TCP port scanner & banner grabber
│   ├── tls_audit.py         # TLS/SSL certificate & protocol auditor
│   ├── http_audit.py        # HTTP security headers, cookies & exposure auditor
│   ├── docker_audit.py      # Docker container & image security auditor
│   ├── proxmox_audit.py     # Proxmox VE cluster, node, VM & LXC auditor
│   └── host_audit.py        # Host SSH daemon, file permissions & firewall auditor
├── storage/
│   ├── __init__.py
│   └── history.py           # Local SQLite audit history & score trend store
├── notifier/
│   ├── __init__.py
│   └── webhook.py           # Discord, Slack, ntfy & generic webhook dispatcher
├── remediator/
│   ├── __init__.py
│   └── fixer.py             # Interactive & dry-run auto-remediation engine
├── reporter/
│   ├── __init__.py
│   ├── diff.py              # Drift detection between JSON reports
│   ├── generator.py         # HTML v2, JSON v2.0, SARIF 2.1.0 & optional PDF exporter
│   └── template.html        # Standalone offline-ready HTML v2 dashboard template
└── tests/                   # pytest unit test suite
```

---

## Installation

### Prerequisites
- **Python 3.11+**
- Optional (for `--pdf` export): WeasyPrint system dependencies (Pango, Cairo, GDK-PixBuf). If these are not installed, AegisInfra still generates the HTML report cleanly and logs a warning.

### Setup

```bash
git clone <your-repo-url> AegisInfra
cd AegisInfra

python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows (PowerShell):
.venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

---

## Quick Start (Recommended)

### Windows (One-Click)
Double-click **`AegisInfra.bat`** in File Explorer. It automatically creates a `venv` (on first run), installs dependencies from `requirements.txt`, runs all verification checks, executes the audit, and opens the HTML report in your default browser.

### Command Line (Linux / macOS / Windows)
Run the unified launcher to automatically initialize `config.yaml` (if missing), verify dependencies & security checks, run the `pytest` suite, and execute the live audit in a single command:

```bash
python start.py
```

### `start.py` Options
- `--config`, `-c` `PATH` — Path to YAML config file (default: `config.yaml`).
- `--skip-checks` — Skip internal self-checks and `pytest` before running the live scan.
- `--check-only` — Run auto-setup, self-checks, and `pytest` without running the live audit.
- `--pdf` — Export a matching `.pdf` report alongside the `.html` report.
- `--json` — Export a machine-readable `.json` report alongside the `.html` report.
- `--sarif` — Export a SARIF 2.1.0 `.sarif` report for GitHub Code Scanning.
- `--baseline` `TARGET` — Compare scan results against a previous JSON report path or `latest` from SQLite history.
- `--only` / `--skip` `KEYS` — Run or exclude specific scanner keys (e.g., `--only network,tls,http`).
- `--save-history` — Persist audit snapshot to the local SQLite history database.
- `--notify` / `--dry-run-notify` — Send (or preview) webhook alerts for active findings meeting `min_severity`.
- `--no-browser` — Do not automatically open the generated HTML report in the default browser.
- `--fix` — Interactively review and apply safe automated fixes after scanning (always prompts for confirmation).
- `--dry-run` — Preview safe remediation commands and API calls without modifying anything.
- `--fail-on` `SEVERITY` — Exit with code `2` if any unfixed finding meets or exceeds the given severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`).

> **Tip:** After the first run creates `config.yaml`, edit it with your target IPs/CIDRs, Docker socket URL, and optional Proxmox VE API token credentials, then re-run `python start.py`.

---

## Direct CLI Usage (`main.py`)

```text
python main.py [COMMAND] [OPTIONS]
```

### Commands

- `init-config`  
  Creates `config.yaml` from `config.example.yaml` if not already present.

- `validate-config`  
  Validates `config.yaml` syntax, Pydantic schema, types, and `${ENV_VAR}` interpolation.
  - `--config`, `-c` `PATH` — Path to YAML config file (default: `config.yaml`).

- `scan`  
  Runs selected/enabled audit modules and writes the report(s).
  - `--config`, `-c` `PATH` — Path to YAML config file (default: `config.yaml`).
  - `--pdf` — Export a matching `.pdf` report alongside the `.html` report.
  - `--json` — Export a machine-readable JSON v2.0 `.json` report alongside the `.html` report.
  - `--sarif` — Export a SARIF 2.1.0 `.sarif` report for GitHub Code Scanning.
  - `--only` / `--skip` `KEYS` — Run or exclude specific scanner keys (`network,tls,http,docker,proxmox,host`).
  - `--baseline` `TARGET` — Compare scan results against a baseline JSON path or `latest` from history.
  - `--save-history` — Persist snapshot to SQLite history database (`general.history_db`).
  - `--notify` / `--dry-run-notify` — Dispatch or preview configured webhook alerts.
  - `--output`, `-o` `PATH` — Override the `output_dir` defined in `config.yaml`.
  - `--fail-on` `SEVERITY` — Exit with code `2` if any unfixed finding meets or exceeds `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `INFO`.

- `history`  
  Lists past audit runs and score trends stored in SQLite.
  - `--db` `PATH` — Path to SQLite history DB (default: `./reports/aegis_history.db`).
  - `--limit`, `-n` `INT` — Number of runs to display (default: `10`).
  - `--host` `HOSTNAME` — Filter runs by hostname.

- `diff <BASELINE_JSON> <CURRENT_JSON>`  
  Compares two JSON reports (supports both v1.0 and v2.0 schemas) and lists newly introduced and resolved findings.
  - `--json-out` `PATH` — Write the structured drift comparison to a JSON file.

### Examples

```bash
# Validate config.yaml and environment variable interpolation
python main.py validate-config

# Run scan with default config.yaml
python main.py scan

# Use a custom config file, save history, compare with latest, and export all formats
python main.py scan --config prod.yaml --json --sarif --pdf --save-history --baseline latest

# Run only network & TLS checks and enforce a CI policy gate
python main.py scan --only network,tls --json --fail-on HIGH --non-interactive

# View historical scores
python main.py history --limit 10
```

---

## Migrating from v1.x to v2.0

- **Strict Config Validation**: `config.yaml` is now validated via Pydantic (`extra="forbid"`). Remove any deprecated/unknown custom keys, and optionally replace plaintext secrets with `${ENV_VAR}` placeholders (e.g., `token_value: "${PROXMOX_TOKEN_VALUE}"`). Run `python main.py validate-config` to verify.
- **JSON Schema `2.0`**: `--json` reports now use `schema_version: "2.0"` and include `compliance_summary`, `rule_id`, and `standards` on each finding. `main.py diff` and `--baseline` continue to support both v1.0 and v2.0 JSON files seamlessly.
- **New Dependency**: `pydantic>=2.5.3` is now an explicit runtime dependency in `requirements.txt` (re-run `pip install -r requirements.txt` when upgrading).

---

## Proxmox VE API Token Setup

For least-privilege auditing, create a dedicated read-only user and API token in Proxmox VE:

### Option A: Proxmox Web UI
1. Navigate to **Datacenter → Permissions → Users** and click **Add** (e.g., User name: `audit`, Realm: `pve` → `audit@pve`).
2. Navigate to **Datacenter → Permissions → API Tokens** and click **Add**:
   - **User**: `audit@pve`
   - **Token ID**: `aegis-token`
   - **Privilege Separation**: Keep **checked** (`privsep=1`).
   - Copy the generated **Token Secret** immediately (it is only shown once).
3. Navigate to **Datacenter → Permissions → Add → API Token Permission**:
   - **Path**: `/`
   - **API Token**: `audit@pve!aegis-token`
   - **Role**: `PVEAuditor`
4. Also grant `PVEAuditor` to the parent user `audit@pve` on `/` if privilege separation is enabled.

### Option B: Proxmox CLI (`pveum`)
Run on a Proxmox node shell:

```bash
pveum user add audit@pve
pveum aclmod / -user audit@pve -role PVEAuditor
pveum user token add audit@pve aegis-token --privsep 1
pveum aclmod / -token 'audit@pve!aegis-token' -role PVEAuditor
```

Update `config.yaml` with the resulting credentials:

```yaml
proxmox:
  enabled: true
  host: "192.0.2.10"
  port: 8006
  user: "audit@pve"
  token_name: "aegis-token"
  token_value: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
  verify_ssl: false
```

---

## Output & Reports

Reports are written to `output_dir` (default `./reports/`) with timestamped filenames:
- `aegis_report_YYYYMMDD_HHMMSS.html`
- `aegis_report_YYYYMMDD_HHMMSS.json` (when `--json` or `generate_json: true` is set)
- `aegis_report_YYYYMMDD_HHMMSS.sarif` (when `--sarif` or `generate_sarif: true` is set)
- `aegis_report_YYYYMMDD_HHMMSS.pdf` (when `--pdf` or `generate_pdf: true` is set)

---

## Testing & Healthcheck

AegisInfra includes both a self-contained verification runner (`healthcheck.py`) and a `pytest` unit test suite (`tests/`).

### 1. Run the Standalone Healthcheck

```bash
python healthcheck.py
```

`healthcheck.py` verifies Python `>= 3.11`, required dependencies, `config.example.yaml` structure, all module imports, and runs a mocked end-to-end dry run (including HTML XSS escaping verification). It exits with `0` if healthy or `1` if any critical check fails. (Missing WeasyPrint system libraries are reported as a non-fatal `WARN`.)

### 2. Run the Unit Test Suite

Install development dependencies and run `pytest`:

```bash
pip install -r requirements-dev.txt
pytest -v
```
