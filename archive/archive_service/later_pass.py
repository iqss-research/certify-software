"""The later pass (paper Appendix B: the pass that gathers pi's confirmation).

It retries timestamp submissions the calendars refused at issue, upgrades pending proofs
(receipts, certificates, heads), seals submissions that were waiting for their receipt's
proof, rewrites each certificate's bundle with the proofs and inclusion proofs now available,
and evaluates findings 7, 8 and 10 on the written bundle. A submission's state after the seal
is what the evidence earns at each pass: confirmed once its proof and its covering heads'
proofs have confirmed, failed while a late finding fails, sealed otherwise; a failed one is
judged again at the next pass, since the archive's own proofs can be repaired. The summary
names each change of state once, so a connector rewrites its records only when they change.

A stored proof that cannot be read is never allowed to stop the pass: it is named in the
summary, set aside, and stamped afresh (a head at once, a receipt's or certificate's at the
next pass), and the pass goes on to the other work.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from rulebook import constants
from rulebook.bundle import read_bundle
from rulebook.coherence import attestation_overdue, window_problems
from rulebook.enc import enc
from rulebook.hashing import sha256
from rulebook.proofs import ProofError
from rulebook.report import FAILED, Report
from rulebook.verify.ledger import check_ledger
from rulebook.verify.timestamps import check_certificate_timestamp
from rulebook.verify.witness import check_witness

from . import records
from .deposit import reissue
from .bundles import expire_bundle_zips, link_bundle_packages, write_submission_bundle
from .seal import evaluate
from .seedchain import low_water
from .stamping import stamp_receipt
from .timestamps import TimestampUnavailable

if TYPE_CHECKING:
    from .service import Archive


@dataclass
class PassSummary:
    """What one pass changed: the proofs confirmed, the submissions moved, the receipts reissued for
    cause ([dead, replacement] pairs), the receipts the archive's attestor was asked about at the
    deadline, and the receipts overdue with no attestor to ask."""
    receipts_confirmed: list[str] = field(default_factory=list)
    heads_confirmed: list[int] = field(default_factory=list)
    sealed: list[str] = field(default_factory=list)
    confirmed: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    still_pending: list[str] = field(default_factory=list)
    keys_waiting_to_close: list[str] = field(default_factory=list)      # retiring keys and what their closing waits on
    chain_warnings: list[str] = field(default_factory=list)             # the one-way chain running low, used up, or not the protocol's length
    unreadable_proofs: list[str] = field(default_factory=list)      # stored proofs that did not read back, stamped afresh
    reissued: list[list[str]] = field(default_factory=list)
    attested: list[str] = field(default_factory=list)
    overdue: list[str] = field(default_factory=list)

    def note_change(self, certificate_hash: str, before: str, after: str) -> None:
        """A submission's state after this pass: named under its new state when it changed,
        under still_pending when it is still waiting."""
        if after == before:
            if after == records.SEALED:
                self.still_pending.append(certificate_hash)
            return
        {records.SEALED: self.sealed, records.CONFIRMED: self.confirmed, records.FAILED: self.failed}[after].append(certificate_hash)


def run_pass(archive: "Archive") -> PassSummary:
    summary = PassSummary()
    _pass_over_receipts(archive, summary)
    _pass_over_heads(archive, summary)
    _pass_over_submissions(archive, summary)
    link_bundle_packages(archive)               # bundles written as copies before 30 October 2026: linked once; nothing afterwards
    expire_bundle_zips(archive)                 # the zips are a cache: a week unfetched, and they go
    _note_retiring_keys(archive, summary)
    _note_chain(archive, summary)
    return summary


def _note_chain(archive: "Archive", summary: PassSummary) -> None:
    """The operator's notice that the signing key's one-way chain runs low or is used up (the
    rotation brings a fresh one), or is not the protocol's length (a chain made for a trial)."""
    chain = archive.keys.seed_chain
    if chain is None:
        return
    if chain.length != constants.SEED_CHAIN_LENGTH:
        summary.chain_warnings.append(f"the signing key's one-way chain has {chain.length} links, not the protocol's "
                                      f"{constants.SEED_CHAIN_LENGTH}: a chain made for a trial, not for a real archive")
    remaining = chain.remaining or 0
    if remaining == 0:
        summary.chain_warnings.append("the signing key's one-way chain is used up: deposits are refused and reissues wait until the key "
                                      "is rotated (archive-service rotate)")
    elif remaining <= low_water(chain.length):
        summary.chain_warnings.append(f"the signing key's one-way chain has {remaining} link(s) left of {chain.length}: rotate the key before it runs out")


def _note_retiring_keys(archive: "Archive", summary: PassSummary) -> None:
    """A key rotated away stays open until its last statement has its public date; the closing
    takes the root key, so the pass only says where things stand (archive-service close-keys)."""
    for entry in archive.keylog.retiring():
        waiting, _ = archive.settlement(entry["key_id"])
        key = entry["key_id"][:8] + "…"
        if waiting:
            summary.keys_waiting_to_close.append(f"key {key} waits on {len(waiting)} statement(s): {waiting[0]}")
        else:
            summary.keys_waiting_to_close.append(f"key {key} can be closed now: archive-service close-keys")


# ---- receipts and heads ---------------------------------------------------------------------------------

def _pass_over_receipts(archive: "Archive", summary: PassSummary) -> None:
    now = archive.clock.now()
    for receipt_hash in archive.deposits.keys():
        record = archive.deposits.get(receipt_hash)
        name = f"receipt-{receipt_hash}.ots"
        if record["proof"]["status"] == records.PROOF_NONE:
            record = stamp_receipt(archive, record)                 # under the stamping lock: a deposit mid-stamp is left alone
        if record["proof"]["status"] == records.PROOF_PENDING:
            outcome = _upgrade(archive, name, record, summary)
            if outcome is not None:
                archive.deposits.put(receipt_hash, record)
            if outcome == records.PROOF_CONFIRMED:
                summary.receipts_confirmed.append(receipt_hash)
            elif outcome is None:
                _attest_if_overdue(archive, record, summary, now)
        if record["proof"]["status"] == records.PROOF_CONFIRMED:
            _reissue_if_outside_window(archive, record, summary)       # each pass, until a newer block lets the reissue happen


def _reissue_if_outside_window(archive: "Archive", record: dict[str, Any], summary: PassSummary) -> None:
    """A proof that confirmed outside the coherence window (paper 3.1): the receipt is reissued for
    cause, unless a replacement already exists (a crash between the two records)."""
    problems = window_problems(record["pulse_block_time"], record["arrival_unix"], record["proof"]["confirmed_time"])
    if not problems or record.get("superseded_by"):
        return
    replacement = reissue(archive, record, "; ".join(problems))
    if replacement is not None:
        summary.reissued.append([record["receipt_hash"], replacement["receipt_hash"]])


def _attest_if_overdue(archive: "Archive", record: dict[str, Any], summary: PassSummary, now: int) -> None:
    """Twelve hours after issue with the proof still pending (paper S3.1, the attestation deadline):
    the archive's own attestor is asked once, or, with none configured, the receipt is recorded as
    overdue for the operator."""
    attestation = record.get("attestation") or {"status": records.ATTESTATION_NONE}
    if attestation["status"] != records.ATTESTATION_NONE or not attestation_overdue(record["arrival_unix"], now):
        return
    if archive.attestor is None:
        record["attestation"] = {"status": records.ATTESTATION_OVERDUE, "reference": None, "unix": now}
        summary.overdue.append(record["receipt_hash"])
    else:
        reference = archive.attestor.attest(sha256(enc(record["receipt"]["statement"])))
        record["attestation"] = {"status": records.ATTESTATION_REQUESTED, "reference": reference, "unix": now}
        summary.attested.append(record["receipt_hash"])
    archive.deposits.put(record["receipt_hash"], record)


def _pass_over_heads(archive: "Archive", summary: PassSummary) -> None:
    """Every head without a recorded confirmation: stamp it if it has no proof, upgrade its proof,
    record the confirmation once it arrives. A confirmed head is finished. A head proof that does
    not read back is set aside and stamped afresh."""
    for head in archive.ledger.heads():
        size = head.signed["statement"]["size"]
        if archive.head_confirmation(size) is not None:
            continue
        digest = sha256(enc(head.signed["statement"]))
        if head.proof is None:
            if not _stamp_head(archive, size, digest):
                continue
            head = archive.ledger.head(size)
        try:
            upgraded, confirmation = _try_upgrade(archive, head.proof)
        except ProofError:
            summary.unreadable_proofs.append(f"head-{size}")
            archive.proofs.put(f"head-{size}.ots.unreadable", head.proof)        # kept aside for inspection
            _stamp_head(archive, size, digest)
            continue
        if confirmation is not None:
            archive.ledger.store_head_proof(size, upgraded)
            archive.record_head_confirmation(size, confirmation.height, confirmation.time)
            summary.heads_confirmed.append(size)


def _stamp(archive: "Archive", name: str, digest: bytes) -> bool:
    try:
        archive.proofs.put(name, archive.timestamps.stamp(digest))
        return True
    except TimestampUnavailable:
        return False


def _stamp_head(archive: "Archive", size: int, digest: bytes) -> bool:
    try:
        archive.ledger.store_head_proof(size, archive.timestamps.stamp(digest))
        return True
    except TimestampUnavailable:
        return False


def _try_upgrade(archive: "Archive", proof: bytes | None):
    """The upgraded proof and its confirmation, if any; the proof unchanged when the calendars
    are unreachable. Raises ProofError when the stored proof itself cannot be read."""
    if proof is None:
        return None, None
    try:
        return archive.timestamps.upgrade(proof)
    except TimestampUnavailable:
        return proof, None


def _upgrade(archive: "Archive", name: str, record: dict[str, Any], summary: PassSummary) -> str | None:
    """Upgrade a stored proof. Returns the record's new proof status when it changed: confirmed
    (the upgraded proof stored), or none when the stored proof did not read back and was set
    aside, so the next pass stamps it afresh; None when nothing changed."""
    try:
        upgraded, confirmation = _try_upgrade(archive, archive.proofs.get(name))
    except ProofError:
        summary.unreadable_proofs.append(name)
        archive.proofs.put(name + ".unreadable", archive.proofs.get(name))
        records.mark_proof(record, records.PROOF_NONE)
        return records.PROOF_NONE
    if confirmation is None:
        return None
    archive.proofs.put(name, upgraded)
    records.mark_proof(record, records.PROOF_CONFIRMED, confirmation.height, confirmation.time)
    return records.PROOF_CONFIRMED


# ---- submissions -----------------------------------------------------------------------------------------

def _pass_over_submissions(archive: "Archive", summary: PassSummary) -> None:
    for certificate_hash in archive.submissions.keys():
        submission = archive.submissions.get(certificate_hash)
        if submission["state"] == records.SUBMITTED or _refused_for_the_archive_s_own_fault(submission):
            outcome = evaluate(archive, submission)
            if outcome.state == records.SEALED:
                summary.sealed.append(certificate_hash)
            submission = outcome.record
        if submission["state"] in (records.SEALED, records.FAILED):
            _finish_sealed(archive, submission, summary)


def _refused_for_the_archive_s_own_fault(submission: dict[str, Any]) -> bool:
    """A refusal at a part only the archive's own state decides is judged afresh at every pass, since
    an author whose certificate was refused for the archive's own fault should not have to resubmit:
    the key-log parts of finding 6 (6.3a, the key's validity; 6.5a, the build's recognition), which
    change when a build's start is moved forward by a deployment and put back the next day
    (2026-10-21); and 9.3, the receipt's stored timestamp proof, which
    the author never touches (2026-11-10: two threads stamped one receipt at once and left a proof
    the gate could not read; the pass sets such a proof aside and stamps afresh). Any other refusal
    stands."""
    return submission["state"] == records.REFUSED and any(part.startswith(("[6.3a]", "[6.5a]", "[9.3]")) for part in submission.get("failed_parts", []))


def _finish_sealed(archive: "Archive", submission: dict[str, Any], summary: PassSummary) -> None:
    """A sealed submission's remaining work: stamp and upgrade its certificate's proof, rewrite its
    bundle with what the ledger now holds, judge the late findings on it, and set the state the
    evidence earns."""
    certificate_hash = submission["certificate_hash"]
    before = submission["state"]
    name = f"certificate-{certificate_hash}.ots"
    if submission["proof"]["status"] == records.PROOF_NONE and _stamp(archive, name, sha256(archive.blobs.read(certificate_hash))):
        records.mark_proof(submission, records.PROOF_PENDING)
    if submission["proof"]["status"] == records.PROOF_PENDING:
        _upgrade(archive, name, submission, summary)
    deposit = archive.deposits.get(submission["receipt_hash"])
    folder = write_submission_bundle(archive, deposit, submission)
    if submission["proof"]["status"] == records.PROOF_NONE:
        summary.still_pending.append(certificate_hash)          # no proof to judge yet: the calendars were unreachable, or the proof is being replaced
        archive.submissions.put(certificate_hash, submission)
        return
    report = _late_findings(archive, folder)
    submission["later_pass"] = report.to_dict()
    submission["failed_parts"] = [f"[{p.code}] {p.title}: {p.detail}" for f in report.findings for p in f.parts if p.state == FAILED]
    if report.failed:
        submission["state"] = records.FAILED
    elif records.proof_confirmed(submission) and _heads_confirmed(archive, deposit, submission):
        submission["state"] = records.CONFIRMED
    else:
        submission["state"] = records.SEALED
    archive.submissions.put(certificate_hash, submission)
    summary.note_change(certificate_hash, before, submission["state"])


def _late_findings(archive: "Archive", folder) -> Report:
    bundle = read_bundle(folder)
    report = Report()
    anchors = archive.trust_anchors()
    report.findings = [check_witness(bundle, anchors), check_certificate_timestamp(bundle), check_ledger(bundle, anchors, None)]
    return report


def _heads_confirmed(archive: "Archive", deposit: dict[str, Any], submission: dict[str, Any]) -> bool:
    """Both lines' covering heads have confirmed timestamp proofs."""
    for position in (deposit["ledger_position"], submission["ledger_position"]):
        head = archive.ledger.head_covering(position)
        if head is None or archive.head_confirmation(head.signed["statement"]["size"]) is None:
            return False
    return True
