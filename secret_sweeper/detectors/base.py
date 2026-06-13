from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from secret_sweeper.models import Finding


class Detector(ABC):
    """Abstract base class for all secret detectors.

    Each concrete detector is **stateless** and operates on a single line of
    text at a time.  The scanner calls :meth:`scan_line` for every line it
    reads; detectors must not accumulate state between calls.

    Subclasses must implement :meth:`scan_line` and may optionally override
    :attr:`name`.
    """

    @property
    def name(self) -> str:
        """Human-readable detector identifier, defaults to the class name.

        Returns:
            The class name of the concrete detector.
        """
        return type(self).__name__

    @abstractmethod
    def scan_line(
        self,
        line: str,
        file_path: Path,
        line_number: int,
    ) -> list[Finding]:
        """Scan a single line and return all findings detected on it.

        Args:
            line: Raw text of the line (no newline terminator).
            file_path: Path of the file being scanned (for ``Finding`` metadata).
            line_number: 1-based line number within the file.

        Returns:
            A (possibly empty) list of :class:`~secret_sweeper.models.Finding`
            instances, one per detected secret.
        """
