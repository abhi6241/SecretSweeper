from __future__ import annotations

import json
from pathlib import Path

import pytest
from rich.console import Console

from secret_sweeper.models import Finding
from secret_sweeper.reporter import (
    filter_by_min_severity,
    render_findings_table,
    render_json,
    render_sarif,
    render_summary,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _finding(
    severity: str = "HIGH",
    secret_type: str = "AWS Access Key ID",
    line_number: int = 1,
    matched: str = "AKIAIOSFODNN7EXAMPLE",
    entropy: float | None = None,
    file_path: str = "src/config.py",
) -> Finding:
    return Finding(
        file_path=Path(file_path),
        line_number=line_number,
        line_content=f'key = "{matched}"',
        detector_name="RegexDetector",
        secret_type=secret_type,
        severity=severity,  # type: ignore[arg-type]
        matched_value=matched,
        entropy_score=entropy,
    )


def _capture_console() -> Console:
    """Return a Console that writes to a string buffer (no terminal)."""
    from io import StringIO
    return Console(file=StringIO(), highlight=False, markup=True)


# ---------------------------------------------------------------------------
# filter_by_min_severity
# ---------------------------------------------------------------------------

class TestFilterByMinSeverity:
    def test_keeps_findings_at_or_above_threshold(self) -> None:
        findings = [
            _finding(severity="CRITICAL"),
            _finding(severity="HIGH"),
            _finding(severity="MEDIUM"),
            _finding(severity="LOW"),
        ]
        result = filter_by_min_severity(findings, "HIGH")
        severities = {f.severity for f in result}
        assert severities == {"CRITICAL", "HIGH"}

    def test_low_keeps_everything(self) -> None:
        findings = [_finding(s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")]
        assert len(filter_by_min_severity(findings, "LOW")) == 4

    def test_critical_keeps_only_critical(self) -> None:
        findings = [_finding(s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")]
        result = filter_by_min_severity(findings, "CRITICAL")
        assert all(f.severity == "CRITICAL" for f in result)

    def test_empty_input_returns_empty(self) -> None:
        assert filter_by_min_severity([], "HIGH") == []


# ---------------------------------------------------------------------------
# render_findings_table
# ---------------------------------------------------------------------------

class TestRenderFindingsTable:
    def test_no_findings_prints_clean_message(self) -> None:
        console = _capture_console()
        render_findings_table([], console)
        output = console.file.getvalue()  # type: ignore[union-attr]
        assert "No secrets detected" in output

    def test_table_contains_secret_type(self) -> None:
        console = _capture_console()
        render_findings_table([_finding()], console)
        output = console.file.getvalue()  # type: ignore[union-attr]
        assert "AWS Access Key ID" in output

    def test_table_contains_line_number(self) -> None:
        console = _capture_console()
        render_findings_table([_finding(line_number=42)], console)
        output = console.file.getvalue()  # type: ignore[union-attr]
        assert "42" in output

    def test_table_does_not_contain_raw_secret(self) -> None:
        secret = "AKIAIOSFODNN7EXAMPLE"
        console = _capture_console()
        render_findings_table([_finding(matched=secret)], console)
        output = console.file.getvalue()  # type: ignore[union-attr]
        assert secret not in output

    def test_entropy_column_shown_when_score_present(self) -> None:
        console = _capture_console()
        render_findings_table([_finding(entropy=4.87)], console)
        output = console.file.getvalue()  # type: ignore[union-attr]
        assert "Entropy" in output

    def test_entropy_column_absent_when_no_scores(self) -> None:
        console = _capture_console()
        render_findings_table([_finding(entropy=None)], console)
        output = console.file.getvalue()  # type: ignore[union-attr]
        assert "Entropy" not in output


# ---------------------------------------------------------------------------
# render_summary
# ---------------------------------------------------------------------------

class TestRenderSummary:
    def test_shows_file_count(self) -> None:
        console = _capture_console()
        render_summary([], elapsed_seconds=1.23, files_scanned=17, console=console)
        output = console.file.getvalue()  # type: ignore[union-attr]
        assert "17" in output

    def test_shows_elapsed_time(self) -> None:
        console = _capture_console()
        render_summary([], elapsed_seconds=2.50, files_scanned=1, console=console)
        output = console.file.getvalue()  # type: ignore[union-attr]
        assert "2.50" in output

    def test_shows_severity_breakdown_when_findings_exist(self) -> None:
        console = _capture_console()
        render_summary([_finding("CRITICAL")], elapsed_seconds=0.1, files_scanned=1, console=console)
        output = console.file.getvalue()  # type: ignore[union-attr]
        assert "CRITICAL" in output


# ---------------------------------------------------------------------------
# render_json
# ---------------------------------------------------------------------------

class TestRenderJson:
    def test_valid_json_output(self) -> None:
        result = render_json([_finding()])
        parsed = json.loads(result)
        assert isinstance(parsed, list)
        assert len(parsed) == 1

    def test_contains_expected_keys(self) -> None:
        parsed = json.loads(render_json([_finding()]))
        record = parsed[0]
        assert "file_path" in record
        assert "line_number" in record
        assert "severity" in record
        assert "secret_type" in record

    def test_raw_secret_not_in_output(self) -> None:
        secret = "AKIAIOSFODNN7EXAMPLE"
        result = render_json([_finding(matched=secret)])
        assert secret not in result
        assert "matched_value" not in result

    def test_empty_findings_returns_empty_array(self) -> None:
        assert json.loads(render_json([])) == []


# ---------------------------------------------------------------------------
# render_sarif
# ---------------------------------------------------------------------------

class TestRenderSarif:
    def test_valid_sarif_structure(self, tmp_path: Path) -> None:
        sarif = json.loads(render_sarif([_finding()], tmp_path))
        assert sarif["version"] == "2.1.0"
        assert "runs" in sarif
        assert len(sarif["runs"]) == 1

    def test_results_length_matches_findings(self, tmp_path: Path) -> None:
        findings = [_finding(), _finding(secret_type="Slack Token", matched="xoxb-abc")]
        sarif = json.loads(render_sarif(findings, tmp_path))
        assert len(sarif["runs"][0]["results"]) == 2

    def test_critical_mapped_to_error_level(self, tmp_path: Path) -> None:
        sarif = json.loads(render_sarif([_finding(severity="CRITICAL")], tmp_path))
        assert sarif["runs"][0]["results"][0]["level"] == "error"

    def test_medium_mapped_to_warning_level(self, tmp_path: Path) -> None:
        sarif = json.loads(render_sarif([_finding(severity="MEDIUM")], tmp_path))
        assert sarif["runs"][0]["results"][0]["level"] == "warning"
