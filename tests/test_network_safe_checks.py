"""Offline safety and gating tests for V2-A integrations."""

import ftplib
import unittest
from unittest.mock import MagicMock, patch

from gandiva.core.network_checks import run_network_checks
from gandiva.integrations.ftp_check import FtpCheck
from gandiva.integrations.http_api_checks import DockerCheck, ElasticsearchCheck, KubernetesCheck
from gandiva.integrations.redis_check import RedisCheck
from gandiva.integrations.smtp_check import SmtpRelayCheck
from gandiva.models.network_checks import NetworkCheckEvidence


def evidence(kind, port=1):
    return NetworkCheckEvidence("192.0.2.1", port, "tcp", kind, True,
                                capability_confirmed=True, confidence="confirmed")


class GatingTests(unittest.TestCase):
    def result(self, services, target="example.test"):
        return {"scan_target": target, "hosts": [{"target_address": "192.0.2.1", "services": services}]}

    @patch("gandiva.core.network_checks.FtpCheck.run", return_value=evidence("anonymous_ftp", 21))
    @patch("gandiva.core.network_checks.RedisCheck.run", return_value=evidence("redis_no_auth", 6379))
    def test_only_nmap_relevant_checks_run(self, redis_run, ftp_run):
        services = [{"port_number": 21, "protocol": "tcp", "port_state": "open", "service_name": "ftp"},
                    {"port_number": 443, "protocol": "tcp", "port_state": "open", "service_name": "https"}]
        checks = run_network_checks(self.result(services))
        ftp_run.assert_called_once()
        redis_run.assert_not_called()
        self.assertEqual([item["check_type"] for item in checks], ["anonymous_ftp"])

    @patch("gandiva.core.network_checks.DnsAxfrCheck.run", return_value=evidence("dns_axfr", 53))
    def test_axfr_requires_explicit_domain_context(self, run):
        service = [{"port_number": 53, "protocol": "tcp", "port_state": "open", "service_name": "domain"}]
        self.assertEqual(run_network_checks(self.result(service, "192.0.2.1")), [])
        run.assert_not_called()

    @patch("gandiva.core.network_checks.RedisCheck.run", side_effect=TimeoutError("secret-token"))
    def test_check_failure_is_non_fatal_and_redacted(self, _run):
        service = [{"port_number": 6379, "protocol": "tcp", "port_state": "open", "service_name": "redis"}]
        checks = run_network_checks(self.result(service))
        self.assertIsNone(checks[0]["capability_confirmed"])
        self.assertNotIn("secret-token", str(checks))


class ProtocolSafetyTests(unittest.TestCase):
    @patch("gandiva.integrations.ftp_check.ftplib.FTP")
    def test_ftp_performs_login_only(self, ftp_class):
        client = ftp_class.return_value
        result = FtpCheck().run("192.0.2.1", 21, 1)
        client.login.assert_called_once_with("anonymous", "gandiva@gandiva.invalid")
        for prohibited in ("storbinary", "retrbinary", "nlst", "dir"):
            getattr(client, prohibited).assert_not_called()
        self.assertTrue(result.capability_confirmed)

    @patch("gandiva.integrations.ftp_check.ftplib.FTP")
    def test_ftp_rejection_is_negative_and_response_redacted(self, ftp_class):
        ftp_class.return_value.login.side_effect = ftplib.error_perm("530 password=planted-secret")
        result = FtpCheck().run("192.0.2.1", 21, 1)
        self.assertFalse(result.capability_confirmed)
        self.assertNotIn("planted-secret", result.error)

    @patch("gandiva.integrations.redis_check.socket.create_connection")
    def test_redis_sends_ping_only(self, connect):
        sock = MagicMock()
        sock.__enter__.return_value = sock
        sock.recv.return_value = b"+PONG\r\n"
        connect.return_value = sock
        result = RedisCheck().run("192.0.2.1", 6379, 1)
        sock.sendall.assert_called_once_with(b"*1\r\n$4\r\nPING\r\n")
        sent = sock.sendall.call_args.args[0].upper()
        for prohibited in (b"SET", b"DEL", b"FLUSH", b"EVAL", b"CONFIG"):
            self.assertNotIn(prohibited, sent)
        self.assertTrue(result.capability_confirmed)

    def test_http_management_checks_use_bounded_get_metadata_only(self):
        cases = [
            (ElasticsearchCheck(), [(200, {}, b'{"version":{"number":"8"},"tagline":"You Know, for Search"}')]),
            (DockerCheck(), [(200, {}, b"OK"), (200, {}, b'{"ApiVersion":"1.43"}')]),
            (KubernetesCheck(), [(200, {}, b'{"gitVersion":"v1","major":"1","minor":"30"}')]),
        ]
        for checker, responses in cases:
            with self.subTest(checker=checker.__class__.__name__), patch.object(checker, "request", side_effect=responses) as request:
                result = checker.run("192.0.2.1", 9200, 1, False)
                self.assertTrue(result.capability_confirmed)
                self.assertTrue(all(call.args[2] in {"/", "/_ping", "/version"} for call in request.call_args_list))

    @patch("gandiva.integrations.smtp_check.smtplib.SMTP")
    def test_smtp_stops_before_data(self, smtp_class):
        client = smtp_class.return_value
        client.mail.return_value = (250, b"ok")
        client.rcpt.return_value = (250, b"ok")
        result = SmtpRelayCheck().run("192.0.2.1", 25, 1)
        client.mail.assert_called_once()
        client.rcpt.assert_called_once()
        client.rset.assert_called_once()
        client.data.assert_not_called()
        client.sendmail.assert_not_called()
        self.assertTrue(result.capability_confirmed)
        self.assertFalse(result.metadata["data_sent"])


if __name__ == "__main__":
    unittest.main()
