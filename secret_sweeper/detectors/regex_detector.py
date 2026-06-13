from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from secret_sweeper.detectors.base import Detector
from secret_sweeper.models import Finding, SeverityLevel


@dataclass(frozen=True, slots=True)
class _Pattern:
    """A compiled regex rule and its associated metadata.

    Attributes:
        name: Display label for the secret type, e.g. ``"AWS Access Key ID"``.
        regex: Compiled regular expression with exactly one capture group that
            isolates the secret token.
        severity: Finding severity when this pattern matches.
    """

    name: str
    regex: re.Pattern[str]
    severity: SeverityLevel


# ---------------------------------------------------------------------------
# Pattern registry — add new patterns here, no logic changes required.
# Patterns are applied in order; the first match per token on a line wins.
# ---------------------------------------------------------------------------
# Each regex MUST contain exactly one capturing group that captures the
# secret value only (not surrounding context), so ``matched_value`` is clean.
# ---------------------------------------------------------------------------
_PATTERNS: list[_Pattern] = [
    _Pattern(
        name="AWS Access Key ID",
        # AKIA followed by exactly 16 uppercase alphanumeric characters.
        regex=re.compile(r"(AKIA[0-9A-Z]{16})"),
        severity="CRITICAL",
    ),
    _Pattern(
        name="AWS Secret Access Key",
        # 40-char base-62 string that appears after an aws_secret context word.
        # O(L) per line where L = line length — single linear pass by the engine.
        regex=re.compile(
            r"(?:aws_secret(?:_access)?_key|AWS_SECRET(?:_ACCESS)?_KEY)"
            r"[^\w]*([A-Za-z0-9/+]{40})"
        ),
        severity="CRITICAL",
    ),
    _Pattern(
        name="GitHub Personal Access Token",
        regex=re.compile(r"(ghp_[A-Za-z0-9]{36})"),
        severity="CRITICAL",
    ),
    _Pattern(
        name="GitHub OAuth Token",
        regex=re.compile(r"(gho_[A-Za-z0-9]{36})"),
        severity="CRITICAL",
    ),
    _Pattern(
        name="GitHub Actions Token",
        regex=re.compile(r"(ghs_[A-Za-z0-9]{36})"),
        severity="CRITICAL",
    ),
    _Pattern(
        name="Slack Token",
        regex=re.compile(r"(xox[baprs]-[0-9A-Za-z\-]{10,})"),
        severity="HIGH",
    ),
    _Pattern(
        name="Private Key Header",
        regex=re.compile(
            r"(-----BEGIN (?:RSA|EC|DSA|OPENSSH|PGP) PRIVATE KEY(?:\s+BLOCK)?-----)"
        ),
        severity="CRITICAL",
    ),
    _Pattern(
        name="Generic API Key",
        # Matches: api_key = "...", apiKey: '...' etc., value ≥ 20 chars.
        regex=re.compile(
            r"""(?i)api[_-]?key\s*[:=]\s*['"]?([A-Za-z0-9\-_.]{20,})['"]?"""
        ),
        severity="HIGH",
    ),
    _Pattern(
        name="Generic Secret Assignment",
        # Matches: secret = "...", SECRET="..." etc., value ≥ 16 chars.
        regex=re.compile(
            r"""(?i)(?:secret|password|passwd|token)\s*[:=]\s*['"]([^'"]{16,})['"]"""
        ),
        severity="MEDIUM",
    ),
]


class RegexDetector(Detector):
    """Detects secrets by matching known patterns against each line of text.

    Patterns are pre-compiled at class load time and shared across all
    instances — construction is O(1).

    Args:
        patterns: Override the default pattern list (useful in tests).
    """

    def __init__(self, patterns: list[_Pattern] | None = None) -> None:
        self._patterns: list[_Pattern] = patterns if patterns is not None else _PATTERNS

    # O(P * L) per line, where P = number of patterns, L = line length.
    # re.findall on a compiled pattern is a single linear scan per pattern.
    def scan_line(
        self,
        line: str,
        file_path: Path,
        line_number: int,
    ) -> list[Finding]:
        """Scan *line* against every registered regex pattern.

        Args:
            line: Raw text of the line (no newline terminator).
            file_path: Path of the file being scanned.
            line_number: 1-based line number within the file.

        Returns:
            One :class:`~secret_sweeper.models.Finding` per unique match.
            A single line can yield multiple findings if several patterns match.
        """
        findings: list[Finding] = []
        for pattern in self._patterns:
            for match in pattern.regex.finditer(line):
                matched_value = match.group(1)
                findings.append(
                    Finding(
                        file_path=file_path,
                        line_number=line_number,
                        line_content=line,
                        detector_name=self.name,
                        secret_type=pattern.name,
                        severity=pattern.severity,
                        matched_value=matched_value,
                        entropy_score=None,
                    )
                )
        return findings
