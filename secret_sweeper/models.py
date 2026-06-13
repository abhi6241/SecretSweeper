from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal


SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]

_REDACT_KEEP = 4  # characters to keep on each side of a redacted secret


@dataclass(frozen=True, slots=True)
class Finding:
    """A single secret detected in a scanned file.

    Attributes:
        file_path: Absolute path to the file containing the finding.
        line_number: 1-based line number of the finding.
        line_content: Raw line text — must never be printed directly; use
            ``Finding.redacted_line`` for display.
        detector_name: Class name of the detector that raised this finding.
        secret_type: Human-readable label, e.g. ``"AWS Access Key ID"``.
        severity: One of CRITICAL / HIGH / MEDIUM / LOW.
        matched_value: The exact token that triggered detection (raw).
        entropy_score: Shannon entropy of the matched token, or ``None`` when
            the finding came from a pure regex detector.
    """

    file_path: Path
    line_number: int
    line_content: str
    detector_name: str
    secret_type: str
    severity: SeverityLevel
    matched_value: str
    entropy_score: float | None = field(default=None)

    @property
    def redacted_line(self) -> str:
        """Return ``line_content`` with ``matched_value`` partially redacted.

        Returns:
            The line with the matched value replaced by
            ``<first4>****<last4>`` so reviewers can identify the token
            family without exposing the full secret.
        """
        if len(self.matched_value) <= _REDACT_KEEP * 2:
            placeholder = "*" * len(self.matched_value)
        else:
            placeholder = (
                self.matched_value[:_REDACT_KEEP]
                + "****"
                + self.matched_value[-_REDACT_KEEP:]
            )
        return self.line_content.replace(self.matched_value, placeholder)
