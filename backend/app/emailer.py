"""Outbound email behind an interface. The SMTP adapter is inert until SMTP_HOST is configured.
Message bodies sent through here must never contain secrets; errors carry only a reason code."""
import smtplib
import ssl
from email.message import EmailMessage
from typing import Protocol


class EmailError(Exception):
    """reason: invalid_address | unavailable | auth"""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class EmailSender(Protocol):
    def send(self, to: str, subject: str, body: str) -> None: ...


class SmtpSender:
    def __init__(self, host: str, port: int, user: str, password: str, sender: str):
        if not host or not sender:
            raise EmailError("unavailable")
        self._host, self._port, self._user, self._password, self._sender = host, port, user, password, sender

    def __repr__(self) -> str:   # never show credentials
        return "SmtpSender()"

    def send(self, to: str, subject: str, body: str) -> None:
        if any(c in to + subject for c in "\r\n"):
            raise EmailError("invalid_address")
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = self._sender, to, subject
        msg.set_content(body)
        try:
            with smtplib.SMTP(self._host, self._port, timeout=10) as s:
                s.starttls(context=ssl.create_default_context())
                if self._user:
                    s.login(self._user, self._password)
                s.send_message(msg)
        except smtplib.SMTPAuthenticationError:
            raise EmailError("auth") from None
        except smtplib.SMTPRecipientsRefused:
            raise EmailError("invalid_address") from None
        except (OSError, smtplib.SMTPException):
            raise EmailError("unavailable") from None
