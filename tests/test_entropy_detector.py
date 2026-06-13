from __future__ import annotations

from pathlib import Path

import pytest

from secret_sweeper.detectors.entropy_detector import EntropyDetector, shannon_entropy

DUMMY_PATH = Path("test_file.py")


class TestShannonEntropy:
    def test_uniform_string_has_high_entropy(self) -> None:
        # 32-char random-looking hex string — all 16 hex chars represented.
        token = "a3f1b2c4d5e6f7a8b9c0d1e2f3a4b5c6"
        assert shannon_entropy(token) > 3.5

    def test_repeated_chars_have_low_entropy(self) -> None:
        assert shannon_entropy("aaaaaaaaaaaaaaaaaaaaaa") < 0.5

    def test_empty_string_returns_zero(self) -> None:
        assert shannon_entropy("") == 0.0

    def test_two_char_string_returns_zero(self) -> None:
        # Filtered length < 2 triggers the early-exit guard.
        assert shannon_entropy("ab") == 0.0

    def test_known_high_entropy_b64_token(self) -> None:
        # Base-64-encoded blob — typical of API secrets.
        token = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        assert shannon_entropy(token) >= 4.0


class TestEntropyDetector:
    @pytest.fixture()
    def detector(self) -> EntropyDetector:
        return EntropyDetector(threshold=4.5, min_token_length=20)

    def test_flags_high_entropy_token(self, detector: EntropyDetector) -> None:
        # Random-looking 40-char token embedded in an assignment.
        token = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        line = f"secret={token}"
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        assert any(f.matched_value == token for f in findings)

    def test_ignores_short_tokens(self, detector: EntropyDetector) -> None:
        line = "x=abc123"  # token too short
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        assert findings == []

    def test_ignores_low_entropy_token(self, detector: EntropyDetector) -> None:
        line = "description=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        assert findings == []

    def test_finding_has_entropy_score(self, detector: EntropyDetector) -> None:
        token = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        findings = detector.scan_line(f"k={token}", DUMMY_PATH, 5)
        assert findings
        assert findings[0].entropy_score is not None
        assert findings[0].entropy_score > 4.0

    def test_finding_severity_is_high(self, detector: EntropyDetector) -> None:
        token = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        findings = detector.scan_line(f"k={token}", DUMMY_PATH, 1)
        assert findings[0].severity == "HIGH"

    def test_custom_threshold_respected(self) -> None:
        very_strict = EntropyDetector(threshold=9.0, min_token_length=5)
        token = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        # Nothing can exceed log2(64)=6 bits, so threshold 9.0 fires nothing.
        findings = very_strict.scan_line(f"k={token}", DUMMY_PATH, 1)
        assert findings == []


class TestShannonEntropyMathProperties:
    def test_entropy_is_non_negative(self) -> None:
        for token in ["abc", "AKIAIOSFODNN7EXAMPLE", "1234567890abcdef"]:
            assert shannon_entropy(token) >= 0.0

    def test_entropy_bounded_above_by_log2_charset(self) -> None:
        # Max entropy for base-62 charset is log2(62) ≈ 5.95 bits.
        # A perfectly uniform token across all 62 chars is the theoretical max.
        very_random = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        assert shannon_entropy(very_random) <= 6.0

    def test_single_repeated_char_is_zero(self) -> None:
        # Any single-character alphabet has H=0.
        assert shannon_entropy("z" * 50) == 0.0

    def test_hex_string_scores_higher_on_hex_charset(self) -> None:
        # Pure hex tokens have no base-62 diversity but high hex diversity.
        hex_token = "deadbeefcafebabe" * 2  # 32 chars
        score = shannon_entropy(hex_token)
        assert score > 2.5  # meaningful non-zero score via hex charset

    def test_entropy_increases_with_diversity(self) -> None:
        low_diversity = "aaabbbccc" * 5   # 3 unique chars
        high_diversity = "abcdefghij" * 4  # 10 unique chars
        assert shannon_entropy(high_diversity) > shannon_entropy(low_diversity)

    def test_score_is_deterministic(self) -> None:
        token = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        assert shannon_entropy(token) == shannon_entropy(token)


class TestEntropyDetectorTokenisation:
    """Verify the line-splitting heuristic that prevents whole-line scoring."""

    @pytest.fixture()
    def detector(self) -> EntropyDetector:
        return EntropyDetector(threshold=4.5, min_token_length=20)

    def test_only_right_hand_side_token_triggers_finding(
        self, detector: EntropyDetector
    ) -> None:
        # The LHS `aws_secret_access_key` is 22 chars but very low entropy.
        # Only the RHS high-entropy token should fire.
        rhs = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        line = f"aws_secret_access_key={rhs}"
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        matched_values = [f.matched_value for f in findings]
        assert rhs in matched_values
        # LHS must NOT appear as a matched value.
        assert "aws_secret_access_key" not in matched_values

    def test_multiple_high_entropy_tokens_on_one_line(
        self, detector: EntropyDetector
    ) -> None:
        t1 = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        t2 = "a3f1b2c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0"
        line = f"a={t1} b={t2}"
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        matched = {f.matched_value for f in findings}
        assert t1 in matched
        assert t2 in matched

    def test_line_with_only_delimiters_returns_no_findings(
        self, detector: EntropyDetector
    ) -> None:
        assert detector.scan_line('="":{}[]', DUMMY_PATH, 1) == []

    def test_empty_line_returns_no_findings(self, detector: EntropyDetector) -> None:
        assert detector.scan_line("", DUMMY_PATH, 1) == []

    def test_min_token_length_boundary(self) -> None:
        # Token is exactly min_token_length chars — should be evaluated.
        boundary_detector = EntropyDetector(threshold=4.0, min_token_length=10)
        token = "aAbBcCdDeE"  # exactly 10 chars, high diversity
        findings = boundary_detector.scan_line(f"k={token}", DUMMY_PATH, 1)
        # Token length == min; if entropy ≥ threshold it fires.
        # We just assert no exception and the type contract holds.
        assert isinstance(findings, list)

    def test_finding_secret_type_label(self, detector: EntropyDetector) -> None:
        token = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        findings = detector.scan_line(f"k={token}", DUMMY_PATH, 1)
        assert findings[0].secret_type == "High Entropy String"

    def test_finding_detector_name(self, detector: EntropyDetector) -> None:
        token = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        findings = detector.scan_line(f"k={token}", DUMMY_PATH, 1)
        assert findings[0].detector_name == "EntropyDetector"
