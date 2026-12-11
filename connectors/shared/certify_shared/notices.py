"""The emails an author gets while the archive works on its own, after they may have closed
everything: the seal (the certificate is ready to publish, with the dataset's formal citation and
the sentence for the paper) and a later check that failed.

One email per change of state, which the archive's later pass names once. It goes to the address
of the author's repository account, kept with the registration (readable by the service alone),
and to no one else; the event log records that a notice was sent, never the address. A notice
that cannot be sent is logged and never stops the pass. Every notice ends by saying where to turn
with a question (1 October 2026: no dead ends), from the service's settings.
"""
from __future__ import annotations

import smtplib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from archive_service import records
from archive_service.later_pass import PassSummary
from archive_service.service import Archive

from .citation import Citation
from .mailer import Mailer
from .store import Store


@dataclass(frozen=True)
class Notice:
    subject: str
    body: str


@dataclass(frozen=True)
class Contacts:
    """Where an author turns with a question; a line is left out when its address is not set."""
    software: str | None = None       # certification, this message, the software
    repository: str | None = None     # the replication dataset, the account, publishing: the repository's support
    website: str | None = None        # how certification works

    def in_one_line(self) -> str:
        """The same addresses for a place that holds one line (a workflow's answer)."""
        parts = []
        if self.software:
            parts.append(f"questions about certification: {self.software}")
        if self.repository:
            parts.append(f"about the dataset or publishing: {self.repository}")
        if self.website:
            parts.append(f"how certification works: {self.website}")
        return "; ".join(parts)

    def where_to_turn(self, dataset_url: str, tool_url: str) -> str:
        lines = ["If you have a question:"]
        if self.software:
            lines.append(f"  - about certification, this message or the software: {self.software}")
        if self.repository:
            lines.append(f"  - about your replication dataset, your account or publishing: {self.repository}")
        if self.website:
            lines.append(f"  - how certification works: {self.website}")
        lines.append(f"  - your replication dataset's page: {dataset_url}")
        lines.append(f"  - the certification checklist: {tool_url}")
        return "\n".join(lines)


def sealed_notice(pid: str, dataset_url: str, tool_url: str, submission: dict[str, Any], citation: Citation | None,
                  contacts: Contacts) -> Notice:
    cite = f"Cite it in your paper as:\n\n{citation.as_text()}\n\n" if citation is not None else ""
    return Notice(
        "Your replication certificate is sealed",
        f"The archive has sealed the replication certificate for your replication dataset {pid}.\n\n"
        f"It is ready to publish. Go back to your AI assistant and say \"publish\", or publish the\n"
        f"replication dataset yourself from its page: {dataset_url}\n\n"
        f"{cite}"
        f"Certificate fingerprint: {submission['certificate_hash']}\n\n"
        f"{contacts.where_to_turn(dataset_url, tool_url)}\n\n"
        f"{_FOOTER}",
    )


def failed_notice(pid: str, dataset_url: str, tool_url: str, submission: dict[str, Any], citation: Citation | None,
                  contacts: Contacts) -> Notice:
    parts = "\n".join(f"  - {part}" for part in submission.get("failed_parts") or []) or "  (no part named)"
    return Notice(
        "A check of your replication certificate failed",
        f"The archive's later check of the replication certificate for your replication dataset {pid} failed:\n\n"
        f"{parts}\n\n"
        f"Nothing has been published. The certification checklist shows what happened.\n\n"
        f"{contacts.where_to_turn(dataset_url, tool_url)}\n\n"
        f"{_FOOTER}",
    )


def reissued_notice(pid: str, dataset_url: str, tool_url: str, new_receipt_hash: str, contacts: Contacts,
                    cause: str = records.REISSUE_FOR_WINDOW) -> Notice:
    """The author's notice when the archive reissued the receipt for cause: the public time mark
    confirmed too late (the window), or no block recorded it within twelve hours and the archive
    started over (the deadline, the default since 11 December 2026). Neither is the author's
    doing; both mean the certified run is made again under the new seed."""
    if cause == records.REISSUE_FOR_DEADLINE:
        subject = "Your deposit's receipt was reissued: the archive started over, so run the certified run again"
        why = ("Twelve hours after your receipt was issued, no Bitcoin block had yet recorded its public time mark, so the\n"
               "archive, as the protocol requires, started over: it set that receipt aside and issued a replacement with a\n"
               "new seed (paper, Section 3.1). Nothing you did caused this; the public timestamp service was slow.")
    else:
        subject = "Your deposit's receipt was reissued: run the certified run again"
        why = ("The public time mark on your first receipt confirmed too late to sit inside the protocol's window, so the\n"
               "archive issued a replacement with a new seed (paper, Section 3.1).")
    return Notice(
        subject,
        f"The archive reissued the receipt for your replication dataset {pid}.\n\n"
        f"{why} Nothing is lost, but the certified run\n"
        f"has to be made again under the new seed:\n\n"
        f"  1. Run `certify deposit` again with the same files; the archive returns the replacement receipt.\n"
        f"  2. Run `certify run`, then `certify submit`, as before.\n\n"
        f"Replacement receipt: {new_receipt_hash}\n\n"
        f"{contacts.where_to_turn(dataset_url, tool_url)}\n\n"
        f"{_FOOTER}",
    )


_FOOTER = ("You receive this message because this replication dataset was registered for certification\n"
           "with your repository account. The address is used only for notices about this certificate.")

def started_over_notice(pid: str, dead_receipt_hash: str, new_receipt_hash: str, dataset_url: str, tool_url: str) -> Notice:
    """The software contact's notice when the archive started over at the attestation deadline,
    so that a person learns of it and not only the log (11 December 2026)."""
    return Notice(
        f"The archive started over on a deposit: twelve hours passed with no Bitcoin block ({pid})",
        f"Twelve hours after the receipt for the replication dataset {pid} was issued, no Bitcoin block had recorded\n"
        f"its public time mark, so the archive started over, as the protocol requires: it set that receipt aside and\n"
        f"issued a replacement with a new seed. The author was emailed that nothing they did caused it and that they\n"
        f"must deposit again with the same files, then run and submit again.\n\n"
        f"Receipt set aside: {dead_receipt_hash}\n"
        f"Replacement receipt: {new_receipt_hash}\n\n"
        f"It means that for twelve hours no public timestamp service landed a block carrying the hash, or none could be\n"
        f"reached. Look at the service's event log (archive_started_over) and at the author's notice (notice_sent,\n"
        f"reissued), and make sure the author knows what to do.\n\n"
        f"The replication dataset's page: {dataset_url}\n"
        f"The certification checklist: {tool_url}",
    )


_NOTICES: dict[str, Callable[[str, str, str, dict[str, Any], Citation | None, Contacts], Notice]] = {
    records.SEALED: sealed_notice,
    records.FAILED: failed_notice,
}


class Notices:
    def __init__(self, *, store: Store, archive: Archive, mailer: Mailer | None,
                 dataset_url: Callable[[str], str], tool_url: Callable[[str], str],
                 citation_for: Callable[[dict[str, Any]], Citation | None], contacts: Contacts) -> None:
        self.store = store
        self.archive = archive
        self.mailer = mailer
        self.dataset_url = dataset_url
        self.tool_url = tool_url
        self.citation_for = citation_for
        self.contacts = contacts

    def reissued(self, deposit: dict[str, Any], new_receipt_hash: str, cause: str = records.REISSUE_FOR_WINDOW) -> None:
        """The author's notice when the archive reissued the receipt for cause (the window, or the
        deadline at which it started over)."""
        registration = self.store.registration_by_hash(deposit.get("secret_hash"))
        address = (registration or {}).get("email")
        if self.mailer is None or not address:
            return
        pid = deposit["dataset_pid"]
        notice = reissued_notice(pid, self.dataset_url(pid), self.tool_url(pid), new_receipt_hash, self.contacts, cause)
        try:
            self.mailer.send(address, notice.subject, notice.body)
            self.store.log("notice_sent", notice="reissued", dataset_pid=pid, receipt_hash=new_receipt_hash)
        except (OSError, smtplib.SMTPException) as exc:
            self.store.log("notice_failed", notice="reissued", dataset_pid=pid, error=str(exc))

    def started_over(self, deposit: dict[str, Any], dead_hash: str, new_hash: str) -> None:
        """The software contact's notice when the archive started over at the deadline: a person
        learns of it, not only the log."""
        address = self.contacts.software
        if self.mailer is None or not address:
            return
        pid = deposit["dataset_pid"]
        notice = started_over_notice(pid, dead_hash, new_hash, self.dataset_url(pid), self.tool_url(pid))
        try:
            self.mailer.send(address, notice.subject, notice.body)
            self.store.log("notice_sent", notice="started_over_operator", dataset_pid=pid, receipt_hash=new_hash)
        except (OSError, smtplib.SMTPException) as exc:
            self.store.log("notice_failed", notice="started_over_operator", dataset_pid=pid, error=str(exc))

    def after_pass(self, summary: PassSummary) -> None:
        """One notice for each submission the pass sealed or found failing."""
        for state, hashes in ((records.SEALED, summary.sealed), (records.FAILED, summary.failed)):
            for certificate_hash in hashes:
                self._notify(certificate_hash, state)

    def _notify(self, certificate_hash: str, state: str) -> None:
        deposit = self.store.deposit_for_certificate(certificate_hash)
        registration = self.store.registration_by_hash((deposit or {}).get("secret_hash"))
        address = (registration or {}).get("email")
        if self.mailer is None or not address:
            self.store.log("notice_skipped", dataset_pid=(deposit or {}).get("dataset_pid"), certificate_hash=certificate_hash, state=state,
                           reason="no mail server configured" if self.mailer is None else "the author opted out or the account has no address")
            return
        pid = deposit["dataset_pid"]
        citation = self.citation_for(deposit) if state == records.SEALED else None
        notice = _NOTICES[state](pid, self.dataset_url(pid), self.tool_url(pid), self.archive.submissions.get(certificate_hash), citation,
                                 self.contacts)
        try:
            self.mailer.send(address, notice.subject, notice.body)
        except (OSError, smtplib.SMTPException) as exc:
            self.store.log("notice_failed", dataset_pid=pid, certificate_hash=certificate_hash, state=state, error=str(exc))
            return
        self.store.log("notice_sent", dataset_pid=pid, certificate_hash=certificate_hash, state=state)
