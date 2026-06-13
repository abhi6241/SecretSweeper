from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from secret_sweeper.scanner import iter_scannable_files, scan_directory, scan_file
from secret_sweeper.detectors.regex_detector import RegexDetector
from secret_sweeper.detectors.entropy_detector import EntropyDetector


class TestIterScannableFiles:
    def test_yields_plain_text_file(self, tmp_path: Path) -> None:
        (tmp_path / "main.py").write_text("print('hello')", encoding="utf-8")
        files = list(iter_scannable_files(tmp_path, use_gitignore=False))
        assert tmp_path / "main.py" in files

    def test_skips_git_directory(self, tmp_path: Path) -> None:
        git_dir = tmp_path / ".git"
        git_dir.mkdir()
        (git_dir / "config").write_text("[core]", encoding="utf-8")
        files = list(iter_scannable_files(tmp_path, use_gitignore=False))
        assert not any(".git" in str(f) for f in files)

    def test_skips_node_modules(self, tmp_path: Path) -> None:
        nm = tmp_path / "node_modules"
        nm.mkdir()
        (nm / "index.js").write_text("module.exports={}", encoding="utf-8")
        files = list(iter_scannable_files(tmp_path, use_gitignore=False))
        assert not any("node_modules" in str(f) for f in files)

    def test_skips_binary_file(self, tmp_path: Path) -> None:
        binary = tmp_path / "image.png"
        binary.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00")
        files = list(iter_scannable_files(tmp_path, use_gitignore=False))
        assert binary not in files

    def test_respects_gitignore(self, tmp_path: Path) -> None:
        (tmp_path / ".gitignore").write_text("*.env\n", encoding="utf-8")
        (tmp_path / "secrets.env").write_text("KEY=value", encoding="utf-8")
        (tmp_path / "main.py").write_text("x=1", encoding="utf-8")
        files = list(iter_scannable_files(tmp_path))
        names = [f.name for f in files]
        assert "secrets.env" not in names
        assert "main.py" in names

    def test_respects_extra_excludes(self, tmp_path: Path) -> None:
        (tmp_path / "build.lock").write_text("locked", encoding="utf-8")
        (tmp_path / "main.py").write_text("x=1", encoding="utf-8")
        files = list(
            iter_scannable_files(tmp_path, use_gitignore=False, extra_excludes=["*.lock"])
        )
        names = [f.name for f in files]
        assert "build.lock" not in names
        assert "main.py" in names

    def test_single_file_path_yields_that_file(self, tmp_path: Path) -> None:
        f = tmp_path / "creds.txt"
        f.write_text("AKIAIOSFODNN7EXAMPLE", encoding="utf-8")
        result = list(iter_scannable_files(f, use_gitignore=False))
        assert result == [f]


class TestScanFile:
    def test_detects_aws_key_in_file(self, tmp_path: Path) -> None:
        f = tmp_path / "config.py"
        f.write_text('key = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
        findings = scan_file(f, [RegexDetector()])
        assert any(finding.secret_type == "AWS Access Key ID" for finding in findings)

    def test_returns_empty_for_clean_file(self, tmp_path: Path) -> None:
        f = tmp_path / "clean.py"
        f.write_text("x = 1\nprint(x)\n", encoding="utf-8")
        findings = scan_file(f, [RegexDetector(), EntropyDetector()])
        assert findings == []

    def test_line_numbers_are_one_based(self, tmp_path: Path) -> None:
        f = tmp_path / "multi.py"
        f.write_text("clean\nAKIAIOSFODNN7EXAMPLE\nclean\n", encoding="utf-8")
        findings = scan_file(f, [RegexDetector()])
        assert findings[0].line_number == 2

    def test_missing_file_returns_empty(self, tmp_path: Path) -> None:
        ghost = tmp_path / "does_not_exist.py"
        findings = scan_file(ghost, [RegexDetector()])
        assert findings == []


class TestScanDirectory:
    def test_end_to_end_finds_aws_key(self, tmp_path: Path) -> None:
        (tmp_path / "creds.py").write_text(
            'aws_key = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8"
        )
        findings = list(scan_directory(tmp_path, use_gitignore=False))
        assert any(f.secret_type == "AWS Access Key ID" for f in findings)

    def test_gitignored_file_not_scanned(self, tmp_path: Path) -> None:
        (tmp_path / ".gitignore").write_text("secrets.py\n", encoding="utf-8")
        (tmp_path / "secrets.py").write_text(
            'key = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8"
        )
        findings = list(scan_directory(tmp_path))
        assert findings == []

    def test_yields_findings_lazily(self, tmp_path: Path) -> None:
        # Generator should yield before exhausting all files.
        (tmp_path / "a.py").write_text('k="AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
        (tmp_path / "b.py").write_text("clean\n", encoding="utf-8")
        gen = scan_directory(tmp_path, use_gitignore=False)
        first = next(gen)
        assert first is not None


# ---------------------------------------------------------------------------
# Mock repository integration tests
# These tests use the `mock_repo` fixture from conftest.py which builds a full
# multi-directory tree with gitignored paths, always-skipped dirs, and binary
# files.  They verify the scanner's behaviour at the orchestration level.
# ---------------------------------------------------------------------------

class TestMockRepoScanning:
    def test_scannable_files_excludes_gitignored_env(self, mock_repo: Path) -> None:
        files = list(iter_scannable_files(mock_repo))
        names = [f.name for f in files]
        assert "prod.env" not in names

    def test_scannable_files_excludes_gitignored_secrets_dir(self, mock_repo: Path) -> None:
        files = list(iter_scannable_files(mock_repo))
        assert not any("secrets" in f.parts for f in files)

    def test_scannable_files_excludes_gitignored_vendor_dir(self, mock_repo: Path) -> None:
        files = list(iter_scannable_files(mock_repo))
        assert not any("vendor" in f.parts for f in files)

    def test_scannable_files_excludes_node_modules(self, mock_repo: Path) -> None:
        files = list(iter_scannable_files(mock_repo))
        assert not any("node_modules" in f.parts for f in files)

    def test_scannable_files_excludes_git_dir(self, mock_repo: Path) -> None:
        files = list(iter_scannable_files(mock_repo))
        assert not any(".git" in f.parts for f in files)

    def test_scannable_files_excludes_binary(self, mock_repo: Path) -> None:
        files = list(iter_scannable_files(mock_repo))
        names = [f.name for f in files]
        assert "binary.bin" not in names

    def test_scannable_files_includes_src_app(self, mock_repo: Path) -> None:
        files = list(iter_scannable_files(mock_repo))
        names = [f.name for f in files]
        assert "app.py" in names

    def test_scannable_files_includes_config_settings(self, mock_repo: Path) -> None:
        files = list(iter_scannable_files(mock_repo))
        names = [f.name for f in files]
        assert "settings.py" in names

    def test_scannable_files_includes_test_file(self, mock_repo: Path) -> None:
        files = list(iter_scannable_files(mock_repo))
        names = [f.name for f in files]
        assert "test_app.py" in names

    def test_scan_finds_aws_key_in_src(self, mock_repo: Path) -> None:
        findings = list(scan_directory(mock_repo))
        assert any(
            f.secret_type == "AWS Access Key ID" and f.file_path.name == "app.py"
            for f in findings
        )

    def test_scan_does_not_find_secrets_in_ignored_files(self, mock_repo: Path) -> None:
        # GitHub PAT in prod.env and Slack token in secrets/api_keys.txt
        # are both gitignored — neither should appear in findings.
        findings = list(scan_directory(mock_repo))
        file_names = {f.file_path.name for f in findings}
        assert "prod.env" not in file_names
        assert "api_keys.txt" not in file_names

    def test_scan_does_not_scan_node_modules(self, mock_repo: Path) -> None:
        findings = list(scan_directory(mock_repo))
        assert not any("node_modules" in f.file_path.parts for f in findings)

    def test_scan_finding_line_number_is_correct(self, mock_repo: Path) -> None:
        # AWS key is on line 2 of src/app.py (see conftest fixture definition).
        findings = list(scan_directory(mock_repo))
        aws_findings = [
            f for f in findings
            if f.secret_type == "AWS Access Key ID" and f.file_path.name == "app.py"
        ]
        assert aws_findings
        assert aws_findings[0].line_number == 2

    def test_no_gitignore_flag_surfaces_ignored_files(self, mock_repo: Path) -> None:
        # With use_gitignore=False, prod.env and vendor/lib.py become scannable.
        findings = list(scan_directory(mock_repo, use_gitignore=False))
        file_names = {f.file_path.name for f in findings}
        # GitHub PAT in prod.env should now be detected.
        assert "prod.env" in file_names

    def test_extra_excludes_removes_file_from_scan(self, mock_repo: Path) -> None:
        findings = list(
            scan_directory(mock_repo, extra_excludes=["src/app.py"])
        )
        assert not any(f.file_path.name == "app.py" for f in findings)

    def test_findings_contain_redactable_values(self, mock_repo: Path) -> None:
        findings = list(scan_directory(mock_repo))
        for f in findings:
            # redacted_line must not contain the raw matched_value.
            assert f.matched_value not in f.redacted_line


class TestScanFileEdgeCases:
    def test_utf8_with_replacement_chars_does_not_raise(self, tmp_path: Path) -> None:
        f = tmp_path / "bad_encoding.py"
        # Write bytes that are not valid UTF-8 — scanner should handle gracefully.
        f.write_bytes(b"key = \xff\xfeAKIAIOSFODNN7EXAMPLE\n")
        # Should not raise; findings list may be empty or contain a hit.
        result = scan_file(f, [RegexDetector()])
        assert isinstance(result, list)

    def test_empty_file_returns_no_findings(self, tmp_path: Path) -> None:
        f = tmp_path / "empty.py"
        f.write_text("", encoding="utf-8")
        assert scan_file(f, [RegexDetector(), EntropyDetector()]) == []

    def test_multiple_secrets_on_same_line(self, tmp_path: Path) -> None:
        f = tmp_path / "multi.py"
        pat = "ghp_" + "A" * 36
        oat = "gho_" + "B" * 36
        f.write_text(f'tokens = "{pat} {oat}"\n', encoding="utf-8")
        findings = scan_file(f, [RegexDetector()])
        secret_types = [fi.secret_type for fi in findings]
        assert "GitHub Personal Access Token" in secret_types
        assert "GitHub OAuth Token" in secret_types

    def test_findings_from_multiple_detectors_on_same_line(self, tmp_path: Path) -> None:
        # Line has a regex-matched key AND a high-entropy token.
        entropy_token = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        f = tmp_path / "double.py"
        f.write_text(
            f'config = "AKIAIOSFODNN7EXAMPLE {entropy_token}"\n', encoding="utf-8"
        )
        findings = scan_file(f, [RegexDetector(), EntropyDetector(threshold=4.0)])
        detector_names = {fi.detector_name for fi in findings}
        assert "RegexDetector" in detector_names
        assert "EntropyDetector" in detector_names

    def test_deeply_nested_file_detected(self, tmp_path: Path) -> None:
        nested = tmp_path / "a" / "b" / "c"
        nested.mkdir(parents=True)
        (nested / "deep.py").write_text('k = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
        findings = list(scan_directory(tmp_path, use_gitignore=False))
        assert any(f.file_path.name == "deep.py" for f in findings)
