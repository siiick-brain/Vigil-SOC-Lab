"""Tests for phishing-sim/send_training.py SMTP host validation."""

import os
import sys
from pathlib import Path
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT / "phishing-sim"))

from send_training import (
    LAB_SMTP_HOSTS,
    send_training_emails,
    validate_smtp_host,
)


class TestValidateSmtpHost:
    def test_allows_vigil_mailpit_hostname_resolving_to_mailpit(self):
        with mock.patch("send_training._resolve_host", return_value="172.30.0.40"):
            validate_smtp_host("vigil-mailpit")

    def test_allows_lab_ip(self):
        validate_smtp_host("172.30.0.40")

    @pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
    def test_refuses_loopback_because_it_is_not_the_lab_mailpit(self, host):
        # Something other than Mailpit can listen on the host loopback.
        with pytest.raises(ValueError, match="outside the lab network"):
            validate_smtp_host(host)

    def test_refuses_other_lab_hosts(self):
        with pytest.raises(ValueError, match="outside the lab network"):
            validate_smtp_host("172.30.0.20")

    def test_refuses_mailpit_name_resolving_elsewhere(self):
        with mock.patch("send_training._resolve_host", return_value="203.0.113.9"):
            with pytest.raises(ValueError, match="outside the lab network"):
                validate_smtp_host("vigil-mailpit")

    def test_refuses_external_smtp(self):
        with pytest.raises(ValueError, match="outside the lab network"):
            validate_smtp_host("smtp.mail.example")

    def test_refuses_public_ip(self):
        with pytest.raises(ValueError, match="outside the lab network"):
            validate_smtp_host("1.2.3.4")

    def test_refuses_rfc1918_outside_lab(self):
        # 192.168.x.x is RFC 1918 but not the lab subnet
        # Mock resolution to return the same address (not in lab hosts)
        with mock.patch("send_training._resolve_host", return_value="192.168.1.100"):
            with pytest.raises(ValueError, match="outside the lab network"):
                validate_smtp_host("192.168.1.100")

    def test_refuses_empty_string(self):
        with pytest.raises(ValueError, match="outside the lab network"):
            validate_smtp_host("")


class TestSendTrainingEmails:
    def test_dry_run_lists_all_emails_without_sending(self):
        results = send_training_emails(
            smtp_host="vigil-mailpit",
            smtp_port=1025,
            recipient="trainee@examplecorp.example",
            dry_run=True,
        )
        assert len(results) == 5
        for r in results:
            assert r["status"] == "dry-run"

    def test_dry_run_does_not_call_smtp(self):
        with mock.patch("send_training.smtplib.SMTP") as mock_smtp:
            send_training_emails(
                smtp_host="vigil-mailpit",
                smtp_port=1025,
                recipient="trainee@examplecorp.example",
                dry_run=True,
            )
            mock_smtp.assert_not_called()

    def test_dry_run_still_refuses_foreign_hosts(self):
        with pytest.raises(ValueError, match="outside the lab network"):
            send_training_emails(smtp_host="127.0.0.1", smtp_port=1025,
                                 recipient="trainee@examplecorp.example", dry_run=True)

    def test_live_send_requires_mailpit_resolution(self):
        with mock.patch("send_training._resolve_host", return_value="vigil-mailpit"):
            with pytest.raises(ValueError, match="outside the lab network"):
                send_training_emails(smtp_host="vigil-mailpit", smtp_port=1025,
                                     recipient="trainee@examplecorp.example")

    def test_refuses_external_host_before_sending(self):
        with pytest.raises(ValueError, match="outside the lab network"):
            send_training_emails(
                smtp_host="smtp.mail.example",
                smtp_port=587,
                recipient="trainee@examplecorp.example",
            )

    def test_send_calls_smtp_for_each_email(self):
        mock_conn = mock.MagicMock()
        mock_smtp_cls = mock.MagicMock(return_value=mock_conn)
        mock_smtp_cls.__enter__ = mock.MagicMock(return_value=mock_conn)
        mock_smtp_cls.__exit__ = mock.MagicMock(return_value=False)

        # Simulate lab DNS: inside the lab network vigil-mailpit resolves to Mailpit.
        with mock.patch("send_training._resolve_host", return_value="172.30.0.40"),                 mock.patch("send_training.smtplib.SMTP") as mock_smtp:
            mock_smtp.return_value.__enter__ = mock.MagicMock(return_value=mock_conn)
            mock_smtp.return_value.__exit__ = mock.MagicMock(return_value=False)
            mock_conn.sendmail.return_value = {}
            results = send_training_emails(
                smtp_host="vigil-mailpit",
                smtp_port=1025,
                recipient="trainee@examplecorp.example",
                dry_run=False,
            )
        # 5 emails, each opens one SMTP connection
        assert mock_smtp.call_count == 5
        sent = [r for r in results if r["status"] == "sent"]
        assert len(sent) == 5


class TestMainAndConnection:
    def test_main_dry_run_works_outside_the_lab(self, monkeypatch, capsys):
        import send_training
        monkeypatch.setattr(send_training, "_resolve_host", lambda host: host)  # no lab DNS
        monkeypatch.setattr(sys, "argv", ["send_training.py", "--dry-run"])
        monkeypatch.delenv("MAILPIT_SMTP_HOST", raising=False)
        assert send_training.main() == 0

    def test_live_send_connects_to_the_validated_address(self):
        with mock.patch("send_training._resolve_host", return_value="172.30.0.40"), \
                mock.patch("send_training.smtplib.SMTP") as mock_smtp:
            send_training_emails(smtp_host="vigil-mailpit", smtp_port=1025,
                                 recipient="trainee@examplecorp.example")
        hosts = {c.args[0] for c in mock_smtp.call_args_list}
        assert hosts == {"172.30.0.40"}  # no second DNS lookup between check and connect
