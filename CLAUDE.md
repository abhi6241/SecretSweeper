# SecretSweeper — Project Blueprint & AI Instructions

## Project Overview

**SecretSweeper** is a production-grade CLI tool that scans local directories for exposed secrets (AWS keys, GitHub tokens, etc.) and high-entropy strings that may indicate unintentional credential leakage.

---

## Tech Stack

| Layer | Library / Tool | Version |
|---|---|---|
| Language | Python | 3.10+ |
| CLI Framework | [Typer](https://typer.tiangolo.com/) | ^0.12 |
| Terminal UI | [Rich](https://rich.readthedocs.io/) | ^13 |
| Testing | [pytest](https://pytest.org/) + pytest-cov | ^8 |
| Packaging | [Poetry](https://python-poetry.org/) | ^1.8 |
| Gitignore Parsing | [pathspec](https://pypi.org/project/pathspec/) | ^0.12 |
| Entropy | stdlib `math` | — |

---

## Repository Layout

```
SecretSweeper/
├── CLAUDE.md                  # This file — blueprint & AI instructions
├── pyproject.toml             # Poetry config, deps, entry points
├── README.md
├── .pre-commit-config.yaml    # Pre-commit hook wiring
├── secret_sweeper/
│   ├── __init__.py
│   ├── cli.py                 # Typer app — entry point only, no logic
│   ├── scanner.py             # Recursive file walker + orchestration
│   ├── detectors/
│   │   ├── __init__.py
│   │   ├── base.py            # Abstract Detector base class
│   │   ├── regex_detector.py  # Pattern-based token detection
│   │   └── entropy_detector.py# Shannon entropy detection
│   ├── gitignore.py           # .gitignore-aware path filtering
│   ├── models.py              # Dataclasses / TypedDicts for findings
│   └── reporter.py            # Rich-powered output formatting
└── tests/
    ├── conftest.py
    ├── test_scanner.py
    ├── test_regex_detector.py
    ├── test_entropy_detector.py
    ├── test_gitignore.py
    └── fixtures/              # Static files used in tests
        ├── clean_file.txt
        ├── aws_key_file.txt
        └── high_entropy_file.txt
```

---

## Core Features

### 1. Recursive File Scanning
- Walk directories recursively using `pathlib.Path.rglob`.
- Skip binary files (detect via `bytes.decode` attempt or null-byte sniff).
- Respect `.gitignore` rules at every directory level using `pathspec`.
- Honor `--exclude` glob patterns passed at the CLI.

### 2. Regex-Based Secret Detection
Detect known token patterns line-by-line. Initial pattern set:

| Secret Type | Pattern Anchor |
|---|---|
| AWS Access Key ID | `AKIA[0-9A-Z]{16}` |
| AWS Secret Access Key | 40-char base62 following `aws_secret` context |
| GitHub Personal Access Token | `ghp_[A-Za-z0-9]{36}` |
| GitHub OAuth Token | `gho_[A-Za-z0-9]{36}` |
| Generic API Key | `api[_-]?key\s*[:=]\s*['"]?[A-Za-z0-9]{20,}` |
| Private Key Header | `-----BEGIN (RSA\|EC\|OPENSSH) PRIVATE KEY-----` |
| Slack Token | `xox[baprs]-[0-9A-Za-z\-]{10,}` |

Patterns are defined as a data structure (not scattered strings) so new patterns can be added without touching logic.

### 3. Shannon Entropy Detection
- Compute Shannon entropy per token on each line.
- Flag tokens with entropy ≥ configurable threshold (default: **4.5 bits**).
- Filter tokens shorter than a minimum length (default: **20 chars**) to suppress false positives.
- Entropy formula: `H = -Σ p(c) * log2(p(c))` over the character distribution of the token.

### 4. Pre-Commit Hook Integration
- Ship a ready-to-use `.pre-commit-config.yaml` that runs `secret-sweeper scan` on staged files.
- Exit code `1` on findings (blocks commit), `0` on clean.

---

## Data Model

All findings are structured — never raw strings passed between modules.

```python
@dataclass
class Finding:
    file_path: Path
    line_number: int
    line_content: str          # redacted in output, raw for internal use
    detector_name: str         # e.g. "AWSKeyDetector", "EntropyDetector"
    secret_type: str           # e.g. "AWS Access Key ID", "High Entropy String"
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    entropy_score: float | None  # populated only by EntropyDetector
```

---

## CLI Interface

```
secret-sweeper scan [PATH] [OPTIONS]

Arguments:
  PATH                   Directory or file to scan [default: .]

Options:
  --exclude TEXT         Glob pattern(s) to exclude (repeatable)
  --entropy-threshold    Float entropy cutoff [default: 4.5]
  --min-token-length     Minimum token length for entropy check [default: 20]
  --format [rich|json|sarif]  Output format [default: rich]
  --no-gitignore         Disable .gitignore filtering
  --severity [CRITICAL|HIGH|MEDIUM|LOW]  Minimum severity to report
  --fail-on-findings     Exit 1 if any findings (for CI use)
  -v, --verbose          Show skipped files
```

---

## AI Coding Rules (Enforced for All Future Prompts)

### Iteration
- **No monolithic outputs.** Each prompt produces one focused module or a small set of cohesive changes.
- Complete the module fully before moving on — no `# TODO` stubs left in delivered code.

### Type Hinting
- All function signatures must carry full type hints: parameters **and** return type (`-> type`).
- Use `from __future__ import annotations` at the top of every module.
- Prefer `TypeAlias`, `Literal`, `TypedDict`, and `dataclass` over loose `dict` / `Any`.

### Docstrings
- **Google-style docstrings** are mandatory on all public functions, classes, and methods.
- Format:
  ```python
  def fn(x: int) -> str:
      """One-line summary.

      Args:
          x: Description of x.

      Returns:
          Description of the return value.

      Raises:
          ValueError: When x is negative.
      """
  ```

### Complexity Notes
- For any algorithm with non-trivial time or space complexity, include a `# O(...)` comment directly above the function explaining the reasoning.
- Example: entropy calculation iterates the character set of a token — note it explicitly.

### Testing
- Every core logic function (detector, scanner, entropy calc) **must** have a corresponding `tests/test_*.py` file.
- Tests use `pytest` fixtures, not ad-hoc setup in test bodies.
- Aim for branch coverage, not just happy-path lines.
- No mocking of the filesystem — use `tmp_path` (pytest built-in fixture) for file-based tests.

### Security
- Never log or print raw secret values. All output of `line_content` must pass through a redaction helper before display.
- Do not `eval`, `exec`, or use `subprocess` with unsanitized input.

### Module Boundaries
- `cli.py` contains **zero** business logic — only argument parsing and delegation.
- `scanner.py` orchestrates but does not implement detection — it calls detectors.
- Detectors are stateless and operate on a single line at a time.

---

## Build & Run Commands

```bash
# Install deps
poetry install

# Run CLI locally
poetry run secret-sweeper scan ./my-project

# Run tests with coverage
poetry run pytest --cov=secret_sweeper --cov-report=term-missing

# Install pre-commit hooks
poetry run pre-commit install
```

---

## Definition of Done (per module)

- [ ] Module fully typed with no `Any` escape hatches.
- [ ] Google-style docstrings on all public symbols.
- [ ] Corresponding `tests/test_<module>.py` exists and passes.
- [ ] `poetry run pytest` exits 0.
- [ ] No raw secrets printed anywhere in output paths.
