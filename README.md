# SecretSweeper

> **Catch exposed credentials before they reach your repository.**

SecretSweeper is a fast, production-grade CLI tool that scans local directories for secrets — AWS keys, GitHub tokens, Slack tokens, private key headers — and high-entropy strings that may indicate unintentional credential leakage. It integrates natively as a pre-commit hook so dangerous commits are blocked automatically.

---

## Features

- **Regex detection** — 9 battle-tested patterns covering AWS, GitHub, Slack, generic API keys, and private key headers
- **Shannon entropy analysis** — catches randomly-generated secrets that no pattern can anticipate
- **`.gitignore`-aware traversal** — honours your existing ignore rules; no double-configuration
- **Multiple output formats** — human-friendly Rich table, machine-readable JSON, and SARIF for GitHub Code Scanning
- **CI-ready exit codes** — `--fail-on-findings` returns exit code `1` when secrets are found
- **Pre-commit integration** — one-line install blocks bad commits at the source
- **Zero business logic in the CLI** — modular architecture makes every detector independently testable

---

## Installation

### Via pip (recommended for end users)

```bash
pip install secret-sweeper
```

### Via pipx (isolated global install)

```bash
pipx install secret-sweeper
```

### Via Poetry (recommended for contributors)

```bash
# Clone the repository
git clone https://github.com/your-org/SecretSweeper.git
cd SecretSweeper

# Install all dependencies (including dev tools)
poetry install

# Verify the install
poetry run secret-sweeper --help
```

### Verify

After any install method, both command names are available:

```bash
secret-sweeper --help
secret-scanner --help   # convenience alias — identical behaviour
```

---

## Quick Start

```bash
# Scan the current directory
secret-sweeper scan .

# Scan a specific path
secret-sweeper scan ~/projects/my-api

# Scan a single file
secret-sweeper scan config/settings.py
```

---

## Usage

```
secret-sweeper scan [PATH] [OPTIONS]
```

`PATH` defaults to `.` (current directory) when omitted.

### Options

| Option | Default | Description |
|---|---|---|
| `--exclude` / `-e` | — | Glob pattern to exclude (repeatable) |
| `--entropy-threshold` | `4.5` | Minimum Shannon entropy (bits) to flag a token |
| `--min-token-length` | `20` | Minimum token length for entropy analysis |
| `--format` / `-f` | `rich` | Output format: `rich`, `json`, or `sarif` |
| `--severity` / `-s` | `LOW` | Minimum severity to report: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` |
| `--no-gitignore` | off | Disable `.gitignore`-based filtering |
| `--fail-on-findings` | off | Exit `1` if any findings are reported (for CI) |
| `--verbose` / `-v` | off | Print each scanned file path to stderr |

### Examples

**Scan and only report HIGH and above:**
```bash
secret-sweeper scan . --severity HIGH
```

**Exclude generated and dependency directories:**
```bash
secret-sweeper scan . --exclude "dist/**" --exclude "*.lock"
```

**CI pipeline — fail the build on any finding:**
```bash
secret-sweeper scan . --fail-on-findings --severity HIGH
```

**Export findings as JSON for downstream processing:**
```bash
secret-sweeper scan . --format json > findings.json
```

**Export as SARIF for GitHub Code Scanning upload:**
```bash
secret-sweeper scan . --format sarif > results.sarif
```

**Raise entropy sensitivity (fewer false positives, may miss weak secrets):**
```bash
secret-sweeper scan . --entropy-threshold 5.0 --min-token-length 24
```

**Scan a single file verbosely:**
```bash
secret-sweeper scan src/config.py --verbose
```

---

## What SecretSweeper Detects

### Regex patterns

| Secret Type | Severity | Example match |
|---|---|---|
| AWS Access Key ID | CRITICAL | `AKIA[0-9A-Z]{16}` |
| AWS Secret Access Key | CRITICAL | 40-char base-62 after `aws_secret` context |
| GitHub Personal Access Token | CRITICAL | `ghp_...` |
| GitHub OAuth Token | CRITICAL | `gho_...` |
| GitHub Actions Token | CRITICAL | `ghs_...` |
| Private Key Header | CRITICAL | `-----BEGIN RSA PRIVATE KEY-----` |
| Slack Token | HIGH | `xoxb-...` |
| Generic API Key | HIGH | `api_key = "..."` (≥ 20 chars) |
| Generic Secret Assignment | MEDIUM | `password = "..."` (≥ 16 chars) |

### Shannon entropy

Any token longer than `--min-token-length` characters whose Shannon entropy exceeds `--entropy-threshold` bits is flagged as a **High Entropy String** (severity: HIGH). This catches randomly-generated secrets — database passwords, signing keys, session tokens — that match no known pattern.

---

## Output Formats

### Rich (default)

A colour-coded terminal table sorted by severity, with a summary panel:

```
╭───────────────────── SecretSweeper — 2 finding(s) ─────────────────────╮
│ Severity  │ File              │ Line │ Secret Type           │ Detector  │
│ CRITICAL  │ src/config.py     │   12 │ AWS Access Key ID     │ Regex...  │
│ HIGH      │ src/settings.py   │    4 │ High Entropy String   │ Entropy.. │
╰─────────────────────────────────────────────────────────────────────────╯
╭──── Summary ────╮
│ 6 file(s) scanned  •  2 finding(s)  •  0.04s   │
│  2 CRITICAL   0 HIGH   0 MEDIUM   0 LOW         │
╰─────────────────────────────────────────────────╯
```

Raw secret values are **never displayed** — the output shows a redacted form (`AKIA****MPLE`) so findings can be shared safely in logs.

### JSON

```bash
secret-sweeper scan . --format json
```

```json
[
  {
    "file_path": "src/config.py",
    "line_number": 12,
    "redacted_line": "aws_key = \"AKIA****MPLE\"",
    "detector_name": "RegexDetector",
    "secret_type": "AWS Access Key ID",
    "severity": "CRITICAL",
    "entropy_score": null
  }
]
```

### SARIF

```bash
secret-sweeper scan . --format sarif > results.sarif
```

Upload to GitHub via the Code Scanning API or include in a workflow step:

```yaml
- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

---

## Pre-Commit Hook

SecretSweeper ships a pre-commit hook that blocks commits containing secrets.

### Step 1 — Install pre-commit

```bash
pip install pre-commit
# or
pipx install pre-commit
```

### Step 2 — Add to `.pre-commit-config.yaml`

Copy the configuration below into the `.pre-commit-config.yaml` at your repository root (or use the one shipped with this project):

```yaml
repos:
  - repo: local
    hooks:
      - id: secret-sweeper
        name: SecretSweeper — detect exposed secrets
        language: system
        entry: secret-sweeper
        args:
          - scan
          - "."
          - --fail-on-findings
          - --format
          - rich
          - --severity
          - HIGH
        pass_filenames: false
        always_run: true
```

### Step 3 — Install the hook

```bash
pre-commit install
```

### Step 4 — Verify

```bash
# Run manually against all files
pre-commit run secret-sweeper --all-files
```

From this point on, every `git commit` will run SecretSweeper first. If any HIGH or CRITICAL secret is found, the commit is **blocked** and the findings are printed to the terminal.

---

## Development

```bash
# Install with dev dependencies
poetry install

# Run the full test suite
poetry run pytest

# Run with coverage report
poetry run pytest --cov=secret_sweeper --cov-report=term-missing

# Lint
poetry run ruff check .

# Type check
poetry run mypy secret_sweeper/

# Install pre-commit hooks for this repo
poetry run pre-commit install
```

### Project structure

```
secret_sweeper/
├── cli.py                  # Typer entry point — zero business logic
├── scanner.py              # File traversal + orchestration
├── reporter.py             # Rich, JSON, SARIF rendering
├── gitignore.py            # .gitignore-aware path filtering
├── models.py               # Finding dataclass
└── detectors/
    ├── base.py             # Abstract Detector
    ├── regex_detector.py   # Pattern-based detection
    └── entropy_detector.py # Shannon entropy detection
tests/                      # pytest suite — one file per module
```

### Adding a new detector pattern

Open `secret_sweeper/detectors/regex_detector.py` and append a `_Pattern` entry to `_PATTERNS`:

```python
_Pattern(
    name="Stripe Secret Key",
    regex=re.compile(r"(sk_live_[A-Za-z0-9]{24,})"),
    severity="CRITICAL",
),
```

No other files need to change.

---

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Scan completed; no findings above the severity threshold (or `--fail-on-findings` not set) |
| `1` | Findings detected and `--fail-on-findings` is active |
| `2` | Invalid arguments (Typer usage error) |

---

## License

MIT © SecretSweeper Contributors
