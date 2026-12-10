"""Sending one plain-text email through a mail server (SMTP), for the notices to authors.

The server, its account and the sender's address are the connector's settings; the password
lives in the settings file only, which is readable by the service's account alone. Without a
mail server in the settings there is no mailer, and no notice is sent.
"""
from __future__ import annotations

import smtplib
import ssl
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Protocol


class Mailer(Protocol):
    def send(self, to: str, subject: str, body: str) -> None: ...


@dataclass(frozen=True)
class SmtpMailer:
    host: str
    port: int
    sender: str
    user: str | None = None
    password: str | None = None
    reply_to: str | None = None       # where a reply lands: an address people read, not the sending account
    timeout: int = 30

    def compose(self, to: str, subject: str, body: str) -> EmailMessage:
        message = EmailMessage()
        message["From"], message["To"], message["Subject"] = self.sender, to, subject
        if self.reply_to:
            message["Reply-To"] = self.reply_to
        message.set_content(body)
        return message

    def send(self, to: str, subject: str, body: str) -> None:
        """Sends over an encrypted connection (port 465 from the start, any other port upgraded with STARTTLS)."""
        message = self.compose(to, subject, body)
        context = ssl.create_default_context()
        if self.port == 465:
            server = smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout, context=context)
        else:
            server = smtplib.SMTP(self.host, self.port, timeout=self.timeout)
            server.starttls(context=context)
        with server:
            if self.user:
                server.login(self.user, self.password or "")
            server.send_message(message)
