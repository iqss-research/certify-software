"""The watcher (2026-10-05): when work the service repeats on its own fails
(the later pass, the hourly head), someone must hear of it. Not by chat: the failure goes to the
software contact through the mailer, once per failing timer per quiet period so a failure that
repeats every round does not flood the mailbox, and to the event log always (health shows it as
later_pass.last_error). Without a mailer or a contact address the log is the only witness."""
from __future__ import annotations

import smtplib
import time
import traceback
from collections.abc import Callable

from .mailer import Mailer

QUIET_SECONDS = 3600          # one message per failing timer per hour
TRACE_FRAMES, TRACE_CHARS = 8, 2000       # of a failure's traceback: its last frames, at most this many characters

Log = Callable[..., None]


class Watcher:
    def __init__(self, *, mailer: Mailer | None, contact: str | None, public_url: Callable[[], str], log: Log,
                 now: Callable[[], float] = time.time) -> None:
        self.mailer = mailer
        self.contact = contact
        self.public_url = public_url        # asked when a message is written: the service learns its port late in tests
        self.log = log
        self.now = now
        self._last_sent: dict[str, float] = {}

    def failed(self, timer: str, exc: Exception) -> None:
        """A timer's round failed: log it with the traceback's last frames (2026-10-19: a bare
        FileNotFoundError said nothing about where), and tell the contact unless told within the quiet period."""
        self.log("timer_failed", timer=timer, error=repr(exc), trace="".join(traceback.format_exception(exc)[-TRACE_FRAMES:])[-TRACE_CHARS:])
        if self.mailer is None or not self.contact:
            return
        last = self._last_sent.get(timer)
        if last is not None and self.now() - last < QUIET_SECONDS:
            return
        address = self.public_url()
        subject = f"[certify-dv at {address}] the {timer} is failing"
        body = (f"The certification service's {timer} failed at {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(self.now()))}:\n\n"
                f"    {exc!r}\n\n"
                f"It runs again at its next interval. While it fails, {address}/health shows the error under later_pass; the event log "
                f"({address}/events) has every attempt. This message repeats at most once an hour per failing timer.\n")
        try:
            self.mailer.send(self.contact, subject, body)
        except (OSError, smtplib.SMTPException) as mail_error:
            self.log("watch_notice_failed", timer=timer, error=str(mail_error))
            return
        self._last_sent[timer] = self.now()
        self.log("watch_notice_sent", timer=timer)
