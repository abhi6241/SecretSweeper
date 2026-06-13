from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture()
def tmp_repo(tmp_path: Path) -> Path:
    """Return a temporary directory that mimics a project root.

    The directory contains a ``.gitignore`` that ignores ``secrets/`` and
    ``*.env`` files, and a ``.git`` stub directory.
    """
    (tmp_path / ".git").mkdir()
    (tmp_path / ".gitignore").write_text("secrets/\n*.env\n", encoding="utf-8")
    (tmp_path / "src").mkdir()
    return tmp_path


@pytest.fixture()
def mock_repo(tmp_path: Path) -> Path:
    """Build a realistic multi-directory project tree for integration tests.

    Tree and expected scanner behaviour
    ------------------------------------
    src/app.py           SCANNABLE  — contains AWS Access Key ID on line 2
    src/utils.py         SCANNABLE  — clean
    config/settings.py   SCANNABLE  — clean
    config/prod.env      GITIGNORED — *.env pattern; contains GitHub PAT
    secrets/api_keys.txt GITIGNORED — secrets/ directory pattern; contains Slack token
    vendor/lib.py        GITIGNORED — vendor/ directory pattern; contains entropy string
    node_modules/pkg.js  ALWAYS SKIPPED (node_modules)
    .git/config          ALWAYS SKIPPED (.git)
    binary.bin           SKIPPED    — null byte detected
    tests/test_app.py    SCANNABLE  — clean

    Args:
        tmp_path: Pytest-provided isolated temporary directory.

    Returns:
        Root ``Path`` of the constructed mock repository.
    """
    # Root .gitignore
    (tmp_path / ".gitignore").write_text(
        "*.env\nsecrets/\nvendor/\nbuild/\n*.pyc\n", encoding="utf-8"
    )

    # .git stub — always skipped
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text(
        "[core]\n\trepositoryformatversion = 0\n", encoding="utf-8"
    )

    # src/ — one dirty file, rest clean
    src = tmp_path / "src"
    src.mkdir()
    (src / "__init__.py").write_text("", encoding="utf-8")
    (src / "app.py").write_text(
        "# Application entry point\n"
        'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
        'print("running")\n',
        encoding="utf-8",
    )
    (src / "utils.py").write_text(
        "def helper() -> str:\n    return 'ok'\n", encoding="utf-8"
    )

    # config/ — prod.env is gitignored via *.env
    config = tmp_path / "config"
    config.mkdir()
    (config / "settings.py").write_text("DEBUG = False\n", encoding="utf-8")
    (config / "prod.env").write_text(
        f"GITHUB_TOKEN=ghp_{'B' * 36}\n", encoding="utf-8"
    )

    # secrets/ — entire directory gitignored
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    (secrets_dir / "api_keys.txt").write_text(
        "SLACK_TOKEN=FAKE_SLACK_TOKEN_FOR_TESTING\n",
        encoding="utf-8",
    )

    # vendor/ — gitignored
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    (vendor / "lib.py").write_text(
        'key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"\n', encoding="utf-8"
    )

    # node_modules/ — always skipped by scanner regardless of .gitignore
    nm = tmp_path / "node_modules"
    nm.mkdir()
    (nm / "package.js").write_text(
        'const k = "AKIAIOSFODNN7EXAMPLE";\n', encoding="utf-8"
    )

    # binary file — skipped via null-byte sniff
    (tmp_path / "binary.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0d")

    # tests/ — clean
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_app.py").write_text(
        "def test_ok() -> None:\n    assert True\n", encoding="utf-8"
    )

    return tmp_path
