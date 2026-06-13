from __future__ import annotations

import math
import re
from pathlib import Path

from secret_sweeper.detectors.base import Detector
from secret_sweeper.models import Finding


# Tokenise lines on whitespace and common delimiters so we test discrete
# tokens rather than whole lines — reduces false positives on long sentences.
_TOKEN_SPLIT_RE: re.Pattern[str] = re.compile(r"""[\s"'`=:,\[\]{}()]+""")

# Character sets used to assess whether a token *looks* like a secret.
# We only run entropy on tokens that are predominantly from these sets.
_HIGH_ENTROPY_CHARSETS: tuple[str, ...] = (
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",  # base-62
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=",  # base-64
    "0123456789abcdefABCDEF",  # hex
)


# O(C) where C = charset length (≤ 65). Called once per token per charset.
def _entropy_for_charset(token: str, charset: str) -> float:
    """Compute Shannon entropy of *token* restricted to *charset* characters.

    Entropy is calculated only over the subset of characters in *token* that
    are members of *charset*.  If fewer than 2 such characters exist the
    function returns 0.0 to avoid meaningless scores on near-empty projections.

    H = -Σ p(c) * log₂(p(c))  over c in charset ∩ token

    Args:
        token: The candidate string to evaluate.
        charset: A string whose characters form the allowed alphabet.

    Returns:
        Shannon entropy in bits (0.0 – log₂(|charset|)).
    """
    charset_set = set(charset)
    filtered = [c for c in token if c in charset_set]
    if len(filtered) < 2:
        return 0.0

    freq: dict[str, int] = {}
    for ch in filtered:
        freq[ch] = freq.get(ch, 0) + 1

    length = len(filtered)
    # O(|freq|) ≤ O(|charset|)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


# O(T * C) per line, T = tokens on line, C = number of charsets (3, constant).
def shannon_entropy(token: str) -> float:
    """Return the maximum Shannon entropy of *token* across all charsets.

    Testing against multiple charsets avoids missing hex-encoded secrets that
    score low on a base-62 charset but high on a hex charset.

    Args:
        token: The candidate string.

    Returns:
        The highest entropy score found across all charsets, in bits.
    """
    return max(_entropy_for_charset(token, cs) for cs in _HIGH_ENTROPY_CHARSETS)


class EntropyDetector(Detector):
    """Flags tokens whose Shannon entropy exceeds a configurable threshold.

    High entropy in a token of meaningful length is a strong signal of a
    randomly-generated secret, even when no known pattern matches.

    Args:
        threshold: Minimum entropy (bits) to raise a finding [default: 4.5].
        min_token_length: Tokens shorter than this are skipped [default: 20].
    """

    def __init__(
        self,
        threshold: float = 4.5,
        min_token_length: int = 20,
    ) -> None:
        self._threshold = threshold
        self._min_length = min_token_length

    # O(T * C) per line where T = tokens, C = 3 charsets (constant).
    def scan_line(
        self,
        line: str,
        file_path: Path,
        line_number: int,
    ) -> list[Finding]:
        """Scan *line* for high-entropy tokens.

        The line is split into discrete tokens; each token that meets the
        minimum length requirement is evaluated via :func:`shannon_entropy`.

        Args:
            line: Raw text of the line (no newline terminator).
            file_path: Path of the file being scanned.
            line_number: 1-based line number within the file.

        Returns:
            One :class:`~secret_sweeper.models.Finding` per token that
            exceeds ``self._threshold``.
        """
        findings: list[Finding] = []
        tokens = _TOKEN_SPLIT_RE.split(line)

        for token in tokens:
            if len(token) < self._min_length:
                continue

            score = shannon_entropy(token)
            if score >= self._threshold:
                findings.append(
                    Finding(
                        file_path=file_path,
                        line_number=line_number,
                        line_content=line,
                        detector_name=self.name,
                        secret_type="High Entropy String",
                        severity="HIGH",
                        matched_value=token,
                        entropy_score=round(score, 4),
                    )
                )

        return findings
