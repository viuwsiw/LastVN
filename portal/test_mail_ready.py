import io
import smtplib
import ssl
import unittest
from unittest.mock import patch

from mail_ready import check


class MailReady(unittest.TestCase):
    def setUp(self):
        self.cfg = {"mail": "synthetic@example.test", "password": "fixture"}

    @patch("smtplib.SMTP")
    @patch("smtplib.SMTP_SSL")
    def test_fallback(self, implicit, plain):
        implicit.side_effect = TimeoutError
        with patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(check(self.cfg), "SMTP_TLS_AUTH_OK 587")
        server = plain.return_value
        self.assertEqual(
            [x[0] for x in server.method_calls], ["starttls", "login", "close"]
        )
        ctx = server.starttls.call_args.kwargs["context"]
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)

    @patch("smtplib.SMTP")
    @patch("smtplib.SMTP_SSL")
    def test_denied_no_retry_no_leak(self, implicit, plain):
        implicit.return_value.login.side_effect = smtplib.SMTPAuthenticationError(
            535, b"fixture"
        )
        with patch("sys.stdout", new_callable=io.StringIO) as log:
            self.assertEqual(check(self.cfg), "SMTP_LOGIN_DENIED 465")
            self.assertNotIn("fixture", log.getvalue())
        plain.assert_not_called()
        implicit.return_value.close.assert_called_once()

    @patch("smtplib.SMTP_SSL")
    def test_configuration(self, implicit):
        self.assertEqual(check({"postbox": {}}), "POSTBOX_ACTIVE_SMTP_NOT_USED")
        self.assertEqual(check({}), "MAIL_CONFIG_INCOMPLETE")
        implicit.assert_not_called()
