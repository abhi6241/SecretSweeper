from __future__ import annotations

from pathlib import Path

import pathspec


# Directories that are always pruned regardless of .gitignore content.
_ALWAYS_SKIP: frozenset[str] = frozenset({".git", "node_modules", "__pycache__", ".tox"})


def load_gitignore_spec(root: Path) -> pathspec.PathSpec:
    """Build a ``PathSpec`` from the ``.gitignore`` file at *root*, if present.

    Only the top-level ``.gitignore`` is loaded here; the scanner calls this
    once per root rather than per sub-directory to keep traversal logic simple.

    Args:
        root: The directory that is the scan root.

    Returns:
        A compiled ``PathSpec`` ready for ``spec.match_file()`` calls.
        Returns an empty spec when no ``.gitignore`` exists.
    """
    gitignore_path = root / ".gitignore"
    if not gitignore_path.is_file():
        return pathspec.PathSpec.from_lines("gitwildmatch", [])

    lines = gitignore_path.read_text(encoding="utf-8", errors="replace").splitlines()
    return pathspec.PathSpec.from_lines("gitwildmatch", lines)


def is_path_ignored(
    path: Path,
    root: Path,
    spec: pathspec.PathSpec,
    *,
    use_gitignore: bool = True,
) -> bool:
    """Decide whether *path* should be skipped during a scan.

    Checks (in order):
    1. Any component of the path is in ``_ALWAYS_SKIP``.
    2. The path is matched by the provided ``PathSpec`` (when *use_gitignore*
       is ``True``).

    Args:
        path: The candidate file or directory path.
        root: The scan root; used to compute the relative path for spec
            matching.
        spec: Pre-compiled ``PathSpec`` from :func:`load_gitignore_spec`.
        use_gitignore: When ``False``, skip the spec check entirely.

    Returns:
        ``True`` if the path should be ignored, ``False`` otherwise.
    """
    for part in path.parts:
        if part in _ALWAYS_SKIP:
            return True

    if not use_gitignore:
        return False

    try:
        relative = path.relative_to(root)
    except ValueError:
        return False

    # pathspec expects POSIX-style separators.
    return spec.match_file(relative.as_posix())
