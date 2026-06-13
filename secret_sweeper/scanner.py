from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

from secret_sweeper.detectors.base import Detector
from secret_sweeper.detectors.entropy_detector import EntropyDetector
from secret_sweeper.detectors.regex_detector import RegexDetector
from secret_sweeper.gitignore import is_path_ignored, load_gitignore_spec
from secret_sweeper.models import Finding

# Null-byte presence is the cheapest reliable binary-file heuristic.
_BINARY_SNIFF_BYTES = 8192


def _is_binary(path: Path) -> bool:
    """Return ``True`` if *path* appears to be a binary file.

    Reads up to ``_BINARY_SNIFF_BYTES`` bytes and checks for a null byte,
    which is absent in virtually all plain-text files.

    Args:
        path: The file to inspect.

    Returns:
        ``True`` when a null byte is found, ``False`` otherwise.
    """
    try:
        chunk = path.read_bytes()[:_BINARY_SNIFF_BYTES]
        return b"\x00" in chunk
    except OSError:
        return True


# O(F) overall where F = number of files under *root*; each file is visited
# exactly once.  .gitignore and always-skip checks are O(P) per path where
# P = number of pathspec patterns — negligible in practice.
def iter_scannable_files(
    root: Path,
    *,
    use_gitignore: bool = True,
    extra_excludes: list[str] | None = None,
) -> Generator[Path, None, None]:
    """Yield every text file under *root* that should be scanned.

    Traversal rules (applied in order):
    1. Prune directories in ``_ALWAYS_SKIP`` (``.git``, ``node_modules``, …).
    2. When *use_gitignore* is ``True``, prune paths matched by the root
       ``.gitignore`` spec.
    3. Prune files matched by any pattern in *extra_excludes* (glob syntax).
    4. Skip binary files.

    Args:
        root: Top-level directory to walk.
        use_gitignore: Honour ``.gitignore`` rules when ``True``.
        extra_excludes: Additional glob patterns to exclude, e.g.
            ``["*.lock", "dist/**"]``.

    Yields:
        Absolute ``Path`` objects for each scannable file.
    """
    if not root.is_dir():
        if root.is_file() and not _is_binary(root):
            yield root
        return

    spec = load_gitignore_spec(root) if use_gitignore else None

    from pathspec import PathSpec  # local import to keep top-level clean

    exclude_spec: PathSpec | None = None
    if extra_excludes:
        exclude_spec = PathSpec.from_lines("gitwildmatch", extra_excludes)

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue

        if is_path_ignored(
            path,
            root,
            spec or PathSpec.from_lines("gitwildmatch", []),
            use_gitignore=use_gitignore,
        ):
            continue

        if exclude_spec is not None:
            try:
                relative = path.relative_to(root)
            except ValueError:
                relative = path
            if exclude_spec.match_file(relative.as_posix()):
                continue

        if _is_binary(path):
            continue

        yield path


def scan_file(
    path: Path,
    detectors: list[Detector],
) -> list[Finding]:
    """Run all *detectors* over every line of *path*.

    Reads the file as UTF-8 with ``errors="replace"`` so malformed bytes
    never abort a scan.  Each line is passed to every detector in sequence.

    Args:
        path: The file to scan.
        detectors: Ordered list of :class:`~secret_sweeper.detectors.base.Detector`
            instances to apply.

    Returns:
        All findings from all detectors, ordered by line number.
    """
    findings: list[Finding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings

    for line_number, line in enumerate(text.splitlines(), start=1):
        for detector in detectors:
            findings.extend(detector.scan_line(line, path, line_number))

    return findings


def scan_directory(
    root: Path,
    *,
    use_gitignore: bool = True,
    extra_excludes: list[str] | None = None,
    entropy_threshold: float = 4.5,
    min_token_length: int = 20,
) -> Generator[Finding, None, None]:
    """Scan an entire directory tree and yield each finding as it is found.

    Constructs a default detector stack (regex + entropy) and delegates file
    enumeration to :func:`iter_scannable_files`.

    Args:
        root: Top-level directory (or single file) to scan.
        use_gitignore: Honour ``.gitignore`` rules when ``True``.
        extra_excludes: Additional glob patterns to exclude.
        entropy_threshold: Minimum Shannon entropy to flag a token.
        min_token_length: Minimum token length for entropy evaluation.

    Yields:
        :class:`~secret_sweeper.models.Finding` instances as files are scanned.
    """
    detectors: list[Detector] = [
        RegexDetector(),
        EntropyDetector(
            threshold=entropy_threshold,
            min_token_length=min_token_length,
        ),
    ]

    for file_path in iter_scannable_files(
        root,
        use_gitignore=use_gitignore,
        extra_excludes=extra_excludes,
    ):
        yield from scan_file(file_path, detectors)
