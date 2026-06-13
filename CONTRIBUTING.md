# Contributing to SecretSweeper

Thank you for taking the time to contribute. This document covers everything you need to get from zero to a merged pull request.

---

## Table of Contents

1. [Code of Conduct](#code-of-conduct)
2. [Getting Started](#getting-started)
3. [Project Architecture](#project-architecture)
4. [Development Workflow](#development-workflow)
5. [Coding Standards](#coding-standards)
6. [Writing Tests](#writing-tests)
7. [Adding a New Secret Pattern](#adding-a-new-secret-pattern)
8. [Pull Request Process](#pull-request-process)
9. [Reporting Bugs](#reporting-bugs)
10. [Suggesting Features](#suggesting-features)

---

## Code of Conduct

This project follows the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md). By participating you agree to abide by its terms.

---

## Getting Started

### Prerequisites

- Python 3.10 or newer
- [Poetry](https://python-poetry.org/) 1.8+
- Git

### Fork and clone

```bash
# Fork the repository on GitHub, then:
git clone https://github.com/<your-username>/SecretSweeper.git
cd SecretSweeper
```

### Install dependencies

```bash
poetry install          # installs runtime + dev dependencies
poetry run pre-commit install   # wire the pre-commit hooks
```

### Verify your environment

```bash
poetry run pytest                          # all tests must pass
poetry run ruff check .                    # zero lint errors
poetry run mypy secret_sweeper/            # zero type errors
poetry run secret-sweeper scan . --help    # CLI must respond
```

---

## Project Architecture

```
secret_sweeper/
├── cli.py               # Typer entry point — ZERO business logic
├── scanner.py           # File traversal + detector orchestration
├── reporter.py          # Rich / JSON / SARIF rendering
├── gitignore.py         # .gitignore-aware path filtering (pathspec)
├── models.py            # Finding dataclass — the shared data contract
└── detectors/
    ├── base.py          # Abstract Detector — stateless, per-line interface
    ├── regex_detector.py
    └── entropy_detector.py
tests/
├── conftest.py          # Shared fixtures (tmp_repo, mock_repo)
└── test_*.py            # One test file per source module
```

**Hard module boundary rules (enforced in review):**

- `cli.py` delegates everything — no `if`/`for` logic permitted
- Detectors are stateless — no instance variables that accumulate across `scan_line` calls
- `reporter.py` never imports from `cli.py`
- Raw `matched_value` must never reach any output path — always use `Finding.redacted_line`

---

## Development Workflow

```bash
# Create a feature branch
git checkout -b feat/stripe-token-detector

# Make your changes, then run the full quality gate:
poetry run pytest --cov=secret_sweeper --cov-report=term-missing
poetry run ruff check .
poetry run mypy secret_sweeper/

# Stage and commit — pre-commit hooks run automatically
git add .
git commit -m "feat: add Stripe secret key detector"
```

### Useful one-liners

```bash
# Auto-fix ruff violations
poetry run ruff check . --fix

# Run a single test file
poetry run pytest tests/test_regex_detector.py -v

# Run only tests matching a keyword
poetry run pytest -k "entropy" -v

# Re-run only failing tests
poetry run pytest --lf
```

---

## Coding Standards

All contributions must follow these rules — they are also enforced automatically by `ruff` and `mypy`.

### Type hints

Every function must be fully annotated — parameters **and** return type. Use `from __future__ import annotations` at the top of every module.

```python
# Correct
def scan_line(self, line: str, file_path: Path, line_number: int) -> list[Finding]:
    ...

# Wrong — missing return type
def scan_line(self, line, file_path, line_number):
    ...
```

### Docstrings

All public functions, classes, and methods require **Google-style docstrings**.

```python
def load_gitignore_spec(root: Path) -> pathspec.PathSpec:
    """Build a PathSpec from the .gitignore at root, if present.

    Args:
        root: The directory that is the scan root.

    Returns:
        A compiled PathSpec. Returns an empty spec when no .gitignore exists.
    """
```

### Complexity comments

For any algorithm with non-trivial time or space complexity, add an `# O(...)` comment directly above the function.

```python
# O(T * C) per line where T = tokens, C = 3 charsets (constant).
def scan_line(self, line: str, ...) -> list[Finding]:
```

### No `Any`, no bare `dict`

Prefer `TypeAlias`, `Literal`, `TypedDict`, or `dataclass`. `mypy --strict` is enforced in CI.

### Comments

Default to **no comments**. Add one only when the *why* is non-obvious: a hidden constraint, a subtle invariant, or a workaround for a known bug. Never describe what the code does — well-named identifiers do that.

---

## Writing Tests

- One `tests/test_<module>.py` file per source module — keep them paired.
- Use `pytest` fixtures. Never use `setUp`/`tearDown`-style setup in test bodies.
- Use `tmp_path` (built-in pytest fixture) for all file-based tests — never create real files outside of `tmp_path`.
- Cover the **branch**, not just the happy path.
- No mocking of the filesystem — write actual files to `tmp_path`.

```python
def test_detects_stripe_key(self, detector: RegexDetector) -> None:
    line = 'key = "FAKE_STRIPE_KEY_FOR_TESTING"'
    findings = detector.scan_line(line, Path("config.py"), 1)
    assert any(f.secret_type == "Stripe Secret Key" for f in findings)
```

Coverage gate: `pytest --cov` will fail if branch coverage drops below **80%**.

---

## Adding a New Secret Pattern

1. Open `secret_sweeper/detectors/regex_detector.py`.
2. Append a `_Pattern` entry to `_PATTERNS`. The regex **must** have exactly one capturing group that isolates the secret token.

```python
_Pattern(
    name="Stripe Secret Key",
    regex=re.compile(r"(sk_live_[A-Za-z0-9]{24,})"),
    severity="CRITICAL",
),
```

3. Add tests to `tests/test_regex_detector.py`:
   - A positive test (line that should match)
   - A negative test (line that must not match — e.g. wrong prefix, too short)
   - A severity assertion

4. Update the detection table in `README.md`.

No other files need to change.

---

## Pull Request Process

1. **Branch** off `main` with a descriptive name: `feat/...`, `fix/...`, `docs/...`, `test/...`
2. **Keep PRs focused** — one logical change per PR. Reviewers are humans.
3. **Ensure the quality gate passes locally** before opening the PR:
   ```bash
   poetry run pytest --cov=secret_sweeper
   poetry run ruff check .
   poetry run mypy secret_sweeper/
   ```
4. **Fill in the PR template** — describe what changed and why, not how.
5. **Do not** squash the reviewers' requested changes into a force-push. Push new commits; the maintainer will squash on merge.
6. PRs require **one approving review** and a passing CI run before merge.

### Commit message style

```
<type>(<scope>): <short summary in present tense>

type  : feat | fix | docs | test | refactor | chore
scope : detector | scanner | cli | reporter | gitignore | models | deps
```

Examples:
```
feat(detector): add Stripe secret key pattern
fix(entropy): return 0.0 for single-character tokens
test(scanner): add mock_repo integration suite
docs: add pre-commit usage instructions
```

---

## Reporting Bugs

Open a GitHub issue and include:

1. **SecretSweeper version** — `secret-sweeper --version`
2. **Python version** — `python --version`
3. **OS and architecture**
4. **Minimal reproduction** — the smallest file or command that triggers the bug
5. **Expected vs actual behaviour**
6. **Full terminal output** (redact any real secrets before pasting)

---

## Suggesting Features

Open a GitHub issue with the label **enhancement** and describe:

1. **The problem you are trying to solve** — not the solution
2. **The proposed behaviour**
3. **Any alternatives you considered**
4. **Whether you are willing to implement it**

Feature requests that include a working prototype in the issue body move to the front of the queue.

---

Thank you for making SecretSweeper better.
