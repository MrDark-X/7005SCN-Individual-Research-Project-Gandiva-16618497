"""Non-delivery SMTP relay configuration validation."""

import smtplib
import ssl

from gandiva.models.network_checks import NetworkCheckEvidence


class SmtpRelayCheck:
    """Test envelope-stage relay acceptance and stop before DATA."""

    def run(self, target: str, port: int, timeout: float) -> NetworkCheckEvidence:
        client: smtplib.SMTP
        if port == 465:
            client = smtplib.SMTP_SSL(target, port, timeout=timeout, context=ssl.create_default_context())
        else:
            client = smtplib.SMTP(target, port, timeout=timeout)
        try:
            client.ehlo_or_helo_if_needed()
            if port == 587 and client.has_extn("starttls"):
                client.starttls(context=ssl.create_default_context())
                client.ehlo()
            mail_code, _ = client.mail("probe-sender@gandiva.invalid")
            rcpt_code, _ = client.rcpt("probe-recipient@gandiva.invalid")
            confirmed = 200 <= mail_code < 300 and 200 <= rcpt_code < 300
            client.rset()
            return NetworkCheckEvidence(target, port, "tcp", "smtp_open_relay", True,
                authenticated=False, anonymous_access=confirmed, capability_confirmed=confirmed,
                response_summary=("SMTP accepted a reserved-domain external envelope; Gandiva issued RSET before DATA and transmitted no message body." if confirmed else "SMTP did not accept the complete non-delivery relay envelope."),
                confidence="confirmed" if confirmed else "high",
                metadata={"mail_stage_accepted": 200 <= mail_code < 300, "recipient_stage_accepted": 200 <= rcpt_code < 300, "data_sent": False})
        finally:
            try:
                client.quit()
            except Exception:
                client.close()
