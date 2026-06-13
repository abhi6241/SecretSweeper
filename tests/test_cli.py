from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from secret_sweeper.cli import app

runner = CliRunner(mix_stderr=False)


@pytest.fixture()
def clean_dir(tmp_path: Path) -> Path:
    (tmp_path / "main.py").write_text("x = 1\nprint(x)\n", encoding="utf-8")
    return tmp_path


@pytest.fixture()
def dirty_dir(tmp_path: Path) -> Path:
    (tmp_path / "creds.py").write_text(
        'aws_key = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8"
    )
    return tmp_path


class TestScanCommand:
    def test_clean_directory_exits_zero(self, clean_dir: Path) -> None:
        result = runner.invoke(app, ["scan", str(clean_dir)])
        assert result.exit_code == 0

    def test_clean_directory_prints_no_secrets_message(self, clean_dir: Path) -> None:
        result = runner.invoke(app, ["scan", str(clean_dir)])
        assert "No secrets detected" in result.output

    def test_dirty_directory_exits_zero_by_default(self, dirty_dir: Path) -> None:
        # Without --fail-on-findings the exit code should be 0 even with findings.
        result = runner.invoke(app, ["scan", str(dirty_dir)])
        assert result.exit_code == 0

    def test_dirty_directory_shows_aws_key_type(self, dirty_dir: Path) -> None:
        result = runner.invoke(app, ["scan", str(dirty_dir)])
        assert "AWS Access Key ID" in result.output

    def test_fail_on_findings_exits_one(self, dirty_dir: Path) -> None:
        result = runner.invoke(
            app, ["scan", str(dirty_dir), "--fail-on-findings"]
        )
        assert result.exit_code == 1

    def test_fail_on_findings_clean_stays_zero(self, clean_dir: Path) -> None:
        result = runner.invoke(
            app, ["scan", str(clean_dir), "--fail-on-findings"]
        )
        assert result.exit_code == 0


class TestOutputFormats:
    def test_json_format_produces_valid_structure(self, dirty_dir: Path) -> None:
        import json
        result = runner.invoke(app, ["scan", str(dirty_dir), "--format", "json"])
        assert result.exit_code == 0
        parsed = json.loads(result.output)
        assert isinstance(parsed, list)

    def test_json_format_no_raw_secrets(self, dirty_dir: Path) -> None:
        result = runner.invoke(app, ["scan", str(dirty_dir), "--format", "json"])
        assert "AKIAIOSFODNN7EXAMPLE" not in result.output

    def test_sarif_format_contains_version(self, dirty_dir: Path) -> None:
        import json
        result = runner.invoke(app, ["scan", str(dirty_dir), "--format", "sarif"])
        assert result.exit_code == 0
        sarif = json.loads(result.output)
        assert sarif["version"] == "2.1.0"


class TestSeverityFilter:
    def test_severity_filter_suppresses_lower_findings(self, tmp_path: Path) -> None:
        # MEDIUM finding only (generic secret assignment)
        (tmp_path / "config.py").write_text(
            'password = "this-is-a-medium-secret-value"\n', encoding="utf-8"
        )
        result = runner.invoke(
            app, ["scan", str(tmp_path), "--severity", "CRITICAL"]
        )
        assert "No secrets detected" in result.output

    def test_default_severity_low_shows_all(self, dirty_dir: Path) -> None:
        result = runner.invoke(app, ["scan", str(dirty_dir)])
        assert "AWS Access Key ID" in result.output


class TestExcludeOption:
    def test_excluded_file_not_scanned(self, tmp_path: Path) -> None:
        (tmp_path / "skip.py").write_text(
            'key = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8"
        )
        result = runner.invoke(
            app, ["scan", str(tmp_path), "--exclude", "skip.py"]
        )
        assert "No secrets detected" in result.output


class TestSingleFileArg:
    def test_scan_single_file_directly(self, tmp_path: Path) -> None:
        f = tmp_path / "creds.txt"
        f.write_text('token = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
        result = runner.invoke(app, ["scan", str(f)])
        assert "AWS Access Key ID" in result.output
