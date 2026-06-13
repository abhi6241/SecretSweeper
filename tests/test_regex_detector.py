from __future__ import annotations

from pathlib import Path

import pytest

from secret_sweeper.detectors.regex_detector import RegexDetector

DUMMY_PATH = Path("test_file.py")


@pytest.fixture()
def detector() -> RegexDetector:
    return RegexDetector()


class TestAWSKeyDetection:
    def test_detects_valid_access_key_id(self, detector: RegexDetector) -> None:
        line = 'aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"'
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        assert any(f.secret_type == "AWS Access Key ID" for f in findings)

    def test_no_match_on_short_key(self, detector: RegexDetector) -> None:
        line = "key = AKIASHORT"
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        assert not any(f.secret_type == "AWS Access Key ID" for f in findings)

    def test_detects_aws_secret_key(self, detector: RegexDetector) -> None:
        secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        line = f"aws_secret_access_key={secret}"
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        assert any(f.secret_type == "AWS Secret Access Key" for f in findings)


class TestGitHubTokenDetection:
    def test_detects_github_pat(self, detector: RegexDetector) -> None:
        token = "ghp_" + "A" * 36
        findings = detector.scan_line(f"token={token}", DUMMY_PATH, 2)
        assert any(f.secret_type == "GitHub Personal Access Token" for f in findings)

    def test_detects_github_oauth(self, detector: RegexDetector) -> None:
        token = "gho_" + "B" * 36
        findings = detector.scan_line(f"auth={token}", DUMMY_PATH, 3)
        assert any(f.secret_type == "GitHub OAuth Token" for f in findings)

    def test_no_match_on_wrong_prefix(self, detector: RegexDetector) -> None:
        token = "ghx_" + "C" * 36
        findings = detector.scan_line(f"auth={token}", DUMMY_PATH, 4)
        types = [f.secret_type for f in findings]
        assert "GitHub Personal Access Token" not in types
        assert "GitHub OAuth Token" not in types


class TestPrivateKeyDetection:
    def test_detects_rsa_private_key_header(self, detector: RegexDetector) -> None:
        line = "-----BEGIN RSA PRIVATE KEY-----"
        findings = detector.scan_line(line, DUMMY_PATH, 5)
        assert any(f.secret_type == "Private Key Header" for f in findings)
        assert findings[0].severity == "CRITICAL"


class TestSlackToken:
    def test_detects_slack_bot_token(self, detector: RegexDetector) -> None:
        line = "SLACK_TOKEN=FAKE_SLACK_TOKEN_FOR_TESTING"
        findings = detector.scan_line(line, DUMMY_PATH, 6)
        assert any(f.secret_type == "Slack Token" for f in findings)


class TestFindingMetadata:
    def test_finding_carries_correct_line_number(self, detector: RegexDetector) -> None:
        line = "AKIAIOSFODNN7EXAMPLE"
        findings = detector.scan_line(line, DUMMY_PATH, 42)
        assert findings[0].line_number == 42

    def test_finding_carries_file_path(self, detector: RegexDetector) -> None:
        line = "AKIAIOSFODNN7EXAMPLE"
        p = Path("some/nested/file.py")
        findings = detector.scan_line(line, p, 1)
        assert findings[0].file_path == p

    def test_matched_value_not_in_redacted_line(self, detector: RegexDetector) -> None:
        token = "ghp_" + "X" * 36
        line = f"header = '{token}'"
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        assert findings
        assert findings[0].matched_value not in findings[0].redacted_line


class TestGitHubActionsToken:
    def test_detects_github_actions_token(self, detector: RegexDetector) -> None:
        token = "ghs_" + "C" * 36
        findings = detector.scan_line(f"GH_TOKEN={token}", DUMMY_PATH, 1)
        assert any(f.secret_type == "GitHub Actions Token" for f in findings)

    def test_actions_token_severity_is_critical(self, detector: RegexDetector) -> None:
        token = "ghs_" + "D" * 36
        findings = detector.scan_line(token, DUMMY_PATH, 1)
        assert findings[0].severity == "CRITICAL"


class TestGenericApiKey:
    def test_detects_api_key_assignment(self, detector: RegexDetector) -> None:
        line = 'api_key = "abcdefghijklmnopqrstuvwxyz1234"'
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        assert any(f.secret_type == "Generic API Key" for f in findings)

    def test_detects_camel_case_apikey(self, detector: RegexDetector) -> None:
        line = 'apiKey: "abcdefghijklmnopqrstuvwxyz1234"'
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        assert any(f.secret_type == "Generic API Key" for f in findings)

    def test_no_match_on_short_api_key_value(self, detector: RegexDetector) -> None:
        # Value is only 10 chars — below the 20-char minimum.
        line = "api_key = short1234"
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        assert not any(f.secret_type == "Generic API Key" for f in findings)


class TestGenericSecretAssignment:
    def test_detects_password_assignment(self, detector: RegexDetector) -> None:
        line = 'password = "my-super-secret-password"'
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        assert any(f.secret_type == "Generic Secret Assignment" for f in findings)

    def test_detects_token_assignment(self, detector: RegexDetector) -> None:
        line = 'token = "abcdefghijklmnopqrstuvwx"'
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        assert any(f.secret_type == "Generic Secret Assignment" for f in findings)

    def test_no_match_on_short_value(self, detector: RegexDetector) -> None:
        line = 'secret = "tooshort"'
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        assert not any(f.secret_type == "Generic Secret Assignment" for f in findings)

    def test_secret_assignment_severity_is_medium(self, detector: RegexDetector) -> None:
        line = 'password = "a-long-enough-password-value"'
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        medium = [f for f in findings if f.secret_type == "Generic Secret Assignment"]
        assert medium
        assert medium[0].severity == "MEDIUM"


class TestMultipleMatchesOnOneLine:
    def test_two_github_tokens_on_one_line(self, detector: RegexDetector) -> None:
        pat = "ghp_" + "A" * 36
        oat = "gho_" + "B" * 36
        line = f"a={pat} b={oat}"
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        types = [f.secret_type for f in findings]
        assert "GitHub Personal Access Token" in types
        assert "GitHub OAuth Token" in types

    def test_no_findings_on_comment_free_line(self, detector: RegexDetector) -> None:
        assert detector.scan_line("# This is a comment", DUMMY_PATH, 1) == []

    def test_no_findings_on_empty_line(self, detector: RegexDetector) -> None:
        assert detector.scan_line("", DUMMY_PATH, 1) == []


class TestAllPatternsAreCriticalOrHighOrMedium:
    """Regression guard — no pattern should silently downgrade to LOW."""

    def test_aws_key_id_is_critical(self, detector: RegexDetector) -> None:
        findings = detector.scan_line("AKIAIOSFODNN7EXAMPLE", DUMMY_PATH, 1)
        assert findings[0].severity == "CRITICAL"

    def test_slack_token_is_high(self, detector: RegexDetector) -> None:
        line = "SLACK=FAKE_SLACK_TOKEN_FOR_TESTING"
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        slack = [f for f in findings if f.secret_type == "Slack Token"]
        assert slack[0].severity == "HIGH"

    def test_private_key_is_critical(self, detector: RegexDetector) -> None:
        line = "-----BEGIN EC PRIVATE KEY-----"
        findings = detector.scan_line(line, DUMMY_PATH, 1)
        assert findings[0].severity == "CRITICAL"
