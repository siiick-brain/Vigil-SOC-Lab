"""Tests for the EML analyzer tool."""

import json
import os
import sys
import textwrap
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.eml_analyzer import (
    analyze_eml,
    parse_auth_results,
    parse_received_chain,
    parse_reply_to_mismatch,
    parse_urls,
)

EMAILS_DIR = REPO_ROOT / "phishing-sim" / "emails"


class TestEmlFilesExist:
    def test_five_eml_files_exist(self):
        emls = list(EMAILS_DIR.glob("*.eml"))
        assert len(emls) == 5, f"Expected 5 .eml files, found {len(emls)}"

    def test_all_eml_files_have_training_header(self):
        for eml in sorted(EMAILS_DIR.glob("*.eml")):
            content = eml.read_text(encoding="utf-8")
            assert "X-Vigil-Training: true" in content, (
                f"{eml.name} is missing X-Vigil-Training: true header"
            )

    def test_all_eml_files_have_training_subject_prefix(self):
        import email
        import email.policy

        for eml in sorted(EMAILS_DIR.glob("*.eml")):
            raw = eml.read_bytes()
            msg = email.message_from_bytes(raw, policy=email.policy.compat32)
            subject = msg.get("Subject", "")
            assert "[TRAINING]" in subject, (
                f"{eml.name} subject '{subject}' does not contain [TRAINING]"
            )

    def test_no_real_email_addresses(self):
        """Check that no plausible real email addresses (non-example domains) appear."""
        forbidden_patterns = [
            r"@gmail\.com",
            r"@yahoo\.com",
            r"@hotmail\.com",
            r"@outlook\.com",
        ]
        import re
        for eml in sorted(EMAILS_DIR.glob("*.eml")):
            content = eml.read_text(encoding="utf-8")
            for pattern in forbidden_patterns:
                assert not re.search(pattern, content, re.IGNORECASE), (
                    f"{eml.name} contains a real email domain matching {pattern}"
                )


class TestAuthResultParser:
    def _make_msg(self, auth_header: str):
        import email
        raw = f"From: test@example.com\nAuthentication-Results: {auth_header}\n\nBody"
        return email.message_from_string(raw)

    def test_spf_pass(self):
        msg = self._make_msg("mx.example.com; spf=pass")
        result = parse_auth_results(msg)
        assert result["spf"] == "pass"

    def test_dkim_fail(self):
        msg = self._make_msg("mx.example.com; dkim=fail")
        result = parse_auth_results(msg)
        assert result["dkim"] == "fail"

    def test_dmarc_none_when_header_missing(self):
        import email
        msg = email.message_from_string("From: a@b.example\n\nBody")
        result = parse_auth_results(msg)
        assert result["dmarc"] == "none"

    def test_all_three_in_one_header(self):
        msg = self._make_msg("mx.example.com; spf=pass dkim=pass dmarc=pass")
        result = parse_auth_results(msg)
        assert result == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}


class TestReplyToMismatch:
    def _make_msg(self, from_addr: str, reply_to: str = ""):
        import email
        lines = [f"From: {from_addr}"]
        if reply_to:
            lines.append(f"Reply-To: {reply_to}")
        lines.append("\nBody")
        return email.message_from_string("\n".join(lines))

    def test_mismatch_detected(self):
        msg = self._make_msg("sender@examplecorp.example", "attacker@evil.example")
        assert parse_reply_to_mismatch(msg) is True

    def test_match_no_mismatch(self):
        msg = self._make_msg("sender@examplecorp.example", "other@examplecorp.example")
        assert parse_reply_to_mismatch(msg) is False

    def test_no_reply_to_header(self):
        msg = self._make_msg("sender@examplecorp.example")
        assert parse_reply_to_mismatch(msg) is False


class TestUrlParser:
    def _make_msg(self, body: str):
        import email
        return email.message_from_string(f"From: a@b.example\nContent-Type: text/plain\n\n{body}")

    def test_urls_are_defanged(self):
        msg = self._make_msg("Click here: http://malicious.example/reset")
        urls = parse_urls(msg)
        assert len(urls) == 1
        assert "[.]" in urls[0] or "[://]" in urls[0]

    def test_no_urls_returns_empty(self):
        msg = self._make_msg("No links here.")
        assert parse_urls(msg) == []


class TestAnalyzeEml:
    def test_ceo_fraud_eml_has_reply_to_mismatch(self):
        eml = EMAILS_DIR / "04-ceo-fraud.eml"
        report = analyze_eml(eml)
        assert report["reply_to_mismatch"] is True

    def test_all_emls_analyzable(self):
        for eml in sorted(EMAILS_DIR.glob("*.eml")):
            report = analyze_eml(eml)
            assert "file" in report
            assert "indicators" in report
            assert isinstance(report["indicators"], list)

    def test_analyze_returns_valid_structure(self):
        eml = EMAILS_DIR / "01-password-expiry.eml"
        report = analyze_eml(eml)
        required_keys = [
            "file", "subject", "from", "reply_to",
            "authentication", "received_ips", "reply_to_mismatch",
            "urls_defanged", "attachments", "indicators",
        ]
        for key in required_keys:
            assert key in report, f"Missing key '{key}' in report"

    def test_training_page_has_no_input_fields(self):
        """Verify the landing page contains no HTML input elements."""
        page = REPO_ROOT / "phishing-sim" / "training-page" / "index.html"
        content = page.read_text(encoding="utf-8")
        import re
        inputs = re.findall(r"<input\b", content, re.IGNORECASE)
        assert not inputs, f"training-page/index.html must not have <input> elements, found {len(inputs)}"
