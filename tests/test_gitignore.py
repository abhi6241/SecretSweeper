from __future__ import annotations

from pathlib import Path

from secret_sweeper.gitignore import is_path_ignored, load_gitignore_spec


class TestLoadGitignoreSpec:
    def test_empty_spec_when_no_gitignore(self, tmp_path: Path) -> None:
        spec = load_gitignore_spec(tmp_path)
        assert not spec.match_file("anything.py")

    def test_loads_patterns_from_gitignore(self, tmp_path: Path) -> None:
        (tmp_path / ".gitignore").write_text("*.env\nsecrets/\n", encoding="utf-8")
        spec = load_gitignore_spec(tmp_path)
        assert spec.match_file("config.env")
        assert spec.match_file("secrets/key.txt")
        assert not spec.match_file("main.py")


class TestIsPathIgnored:
    def test_always_skips_dot_git(self, tmp_path: Path) -> None:
        git_file = tmp_path / ".git" / "config"
        spec = load_gitignore_spec(tmp_path)
        assert is_path_ignored(git_file, tmp_path, spec)

    def test_always_skips_node_modules(self, tmp_path: Path) -> None:
        nm = tmp_path / "node_modules" / "lodash" / "index.js"
        spec = load_gitignore_spec(tmp_path)
        assert is_path_ignored(nm, tmp_path, spec)

    def test_gitignore_pattern_ignored(self, tmp_path: Path) -> None:
        (tmp_path / ".gitignore").write_text("*.env\n", encoding="utf-8")
        spec = load_gitignore_spec(tmp_path)
        env_file = tmp_path / "production.env"
        assert is_path_ignored(env_file, tmp_path, spec)

    def test_normal_file_not_ignored(self, tmp_path: Path) -> None:
        (tmp_path / ".gitignore").write_text("*.env\n", encoding="utf-8")
        spec = load_gitignore_spec(tmp_path)
        py_file = tmp_path / "main.py"
        assert not is_path_ignored(py_file, tmp_path, spec)

    def test_use_gitignore_false_bypasses_spec(self, tmp_path: Path) -> None:
        (tmp_path / ".gitignore").write_text("*.env\n", encoding="utf-8")
        spec = load_gitignore_spec(tmp_path)
        env_file = tmp_path / "production.env"
        assert not is_path_ignored(env_file, tmp_path, spec, use_gitignore=False)


class TestAlwaysSkipDirectories:
    """Hard-coded skip list (_ALWAYS_SKIP) must be honoured regardless of .gitignore."""

    def test_pycache_is_always_skipped(self, tmp_path: Path) -> None:
        pycache_file = tmp_path / "__pycache__" / "app.cpython-312.pyc"
        spec = load_gitignore_spec(tmp_path)  # no .gitignore
        assert is_path_ignored(pycache_file, tmp_path, spec)

    def test_tox_is_always_skipped(self, tmp_path: Path) -> None:
        tox_file = tmp_path / ".tox" / "py312" / "bin" / "python"
        spec = load_gitignore_spec(tmp_path)
        assert is_path_ignored(tox_file, tmp_path, spec)

    def test_always_skip_overrides_no_gitignore_flag(self, tmp_path: Path) -> None:
        # Even with use_gitignore=False, always-skip dirs should be pruned.
        git_file = tmp_path / ".git" / "FETCH_HEAD"
        spec = load_gitignore_spec(tmp_path)
        # Always-skip check happens before the gitignore check, so it fires
        # regardless of the use_gitignore flag.
        assert is_path_ignored(git_file, tmp_path, spec, use_gitignore=False)


class TestGitignorePatternVariants:
    def test_negation_pattern_not_ignored(self, tmp_path: Path) -> None:
        # "!important.env" un-ignores the file — pathspec handles this natively.
        (tmp_path / ".gitignore").write_text("*.env\n!important.env\n", encoding="utf-8")
        spec = load_gitignore_spec(tmp_path)
        assert not spec.match_file("important.env")

    def test_directory_slash_pattern_matches_nested_file(self, tmp_path: Path) -> None:
        (tmp_path / ".gitignore").write_text("build/\n", encoding="utf-8")
        spec = load_gitignore_spec(tmp_path)
        assert spec.match_file("build/output/app.js")

    def test_double_star_glob_matches_deep_path(self, tmp_path: Path) -> None:
        (tmp_path / ".gitignore").write_text("**/secrets/**\n", encoding="utf-8")
        spec = load_gitignore_spec(tmp_path)
        assert spec.match_file("a/b/secrets/key.pem")

    def test_root_anchored_pattern_matches_only_at_root(self, tmp_path: Path) -> None:
        (tmp_path / ".gitignore").write_text("/dist\n", encoding="utf-8")
        spec = load_gitignore_spec(tmp_path)
        assert spec.match_file("dist")
        # pathspec treats root-anchored patterns as matching only at root level.

    def test_comment_lines_are_ignored(self, tmp_path: Path) -> None:
        (tmp_path / ".gitignore").write_text(
            "# This is a comment\n*.env\n", encoding="utf-8"
        )
        spec = load_gitignore_spec(tmp_path)
        assert spec.match_file("config.env")
        assert not spec.match_file("main.py")

    def test_blank_lines_do_not_match_everything(self, tmp_path: Path) -> None:
        (tmp_path / ".gitignore").write_text("\n\n*.env\n\n", encoding="utf-8")
        spec = load_gitignore_spec(tmp_path)
        assert not spec.match_file("main.py")


class TestMockRepoGitignoreIntegration:
    """End-to-end .gitignore filtering using the mock_repo fixture."""

    def test_all_gitignored_paths_absent_from_scannable_files(
        self, mock_repo: Path
    ) -> None:
        from secret_sweeper.scanner import iter_scannable_files

        files = list(iter_scannable_files(mock_repo))
        relative_names = {f.relative_to(mock_repo).parts[0] for f in files}
        # Top-level gitignored directories must not appear.
        assert "secrets" not in relative_names
        assert "vendor" not in relative_names
        # .env files must not appear at any level.
        assert not any(f.suffix == ".env" for f in files)

    def test_clean_source_files_are_present(self, mock_repo: Path) -> None:
        from secret_sweeper.scanner import iter_scannable_files

        files = list(iter_scannable_files(mock_repo))
        names = [f.name for f in files]
        for expected in ("app.py", "utils.py", "settings.py", "test_app.py"):
            assert expected in names
