from __future__ import annotations

from pathlib import Path

from secret_sweeper.models import Finding


def _make_finding(matched: str, line: str) -> Finding:
    return Finding(
        file_path=Path("dummy.py"),
        line_number=1,
        line_content=line,
        detector_name="TestDetector",
        secret_type="Test",
        severity="HIGH",
        matched_value=matched,
    )


class TestFindingRedactedLine:
    def test_long_secret_is_partially_visible(self) -> None:
        secret = "AKIAIOSFODNN7EXAMPLE"  # 20 chars
        line = f'key = "{secret}"'
        f = _make_finding(secret, line)
        redacted = f.redacted_line
        assert secret not in redacted
        assert secret[:4] in redacted
        assert secret[-4:] in redacted

    def test_short_secret_fully_masked(self) -> None:
        secret = "abc"
        f = _make_finding(secret, f"x={secret}")
        assert "***" in f.redacted_line
        assert secret not in f.redacted_line

    def test_original_line_content_unchanged(self) -> None:
        secret = "ghp_" + "A" * 36
        line = f"token={secret}"
        f = _make_finding(secret, line)
        assert f.line_content == line  # raw value unmodified
        assert secret not in f.redacted_line  # display value redacted
