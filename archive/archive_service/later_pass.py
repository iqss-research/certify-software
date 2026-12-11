"""The later pass (paper Appendix B: the pass that gathers pi's confirmation).

It retries timestamp submissions the calendars refused at issue, upgrades pending proofs
(receipts, certificates, heads), keeps the attestation deadline (the archive's own transaction
with a wallet; without one, the default, the receipt is reissued and the run starts over),
seals submissions that were waiting for their receipt's proof, rewrites each certificate's
bundle with the proofs and inclusion proofs now available, and evaluates findings 7, 8 and 10
on the written bundle. It also keeps the renewals under a successor hash function (renewal.py):
one is made when the interval has passed, each one's timestamp is stamped and upgraded, and a
confirmed bundle is rewritten once with every renewal that covers it. A submission's state after the seal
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
from .renewal import pass_over_renewals, renew_if_due
from .seal import evaluate
from .attest import AttestationUnavailable
from .seedchain import low_water
from .stamping import stamp_receipt
from .timestamps import TimestampUnavailable, graft, proof_from_branch

if TYPE_CHECKING:
    from .service import Archive


@dataclass
class PassSummary:
    """What one pass changed: the proofs confirmed, the submissions moved, the receipts reissued for
    cause ([dead, replacement, cause] with the cause records.REISSUE_FOR_WINDOW or
    REISSUE_FOR_DEADLINE, the latter the archive starting over), the receipts the archive's
    attestor was asked about at the deadline, the attestations replaced at a higher fee ([receipt,
    old id, new id]) and confirmed, and what stopped an attestation this pass (the wallet empty,
    the explorer unreachable)."""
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
    attestations_replaced: list[list[str]] = field(default_factory=list)
    attestations_confirmed: list[str] = field(default_factory=list)
    attestation_problems: list[str] = field(default_factory=list)
    renewed: list[int] = field(default_factory=list)                    # renewals made this pass, by ledger position (renewal.py)
    renewals_confirmed: list[int] = field(default_factory=list)         # renewals whose timestamp confirmed this pass
    renewal_problems: list[str] = field(default_factory=list)           # stored files a renewal had to leave out, and a renewal refused
    bundles_renewed: list[str] = field(default_factory=list)            # confirmed bundles rewritten with the renewals that cover them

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
    renew_if_due(archive, summary)
    pass_over_renewals(archive, summary)
    _attach_renewals(archive, summary)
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
        if record["proof"]["status"] == records.PROOF_NONE and not record.get("superseded_by"):
            record = stamp_receipt(archive, record)                 # under the stamping lock: a deposit mid-stamp is left alone; a dead receipt is not stamped afresh
        if record["proof"]["status"] == records.PROOF_PENDING:
            outcome = _upgrade(archive, name, record, summary)
            if outcome is not None:
                archive.deposits.put(receipt_hash, record)
            if outcome == records.PROOF_CONFIRMED:
                summary.receipts_confirmed.append(receipt_hash)
        if record["proof"]["status"] != records.PROOF_CONFIRMED:
            _at_the_deadline(archive, record, summary, now)             # pending, or never accepted by a calendar: the deadline counts the same
        if record["attestation"]["status"] in records.ATTESTATION_WATCHED:
            _watch_attestation(archive, record, summary, now)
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
        summary.reissued.append([record["receipt_hash"], replacement["receipt_hash"], records.REISSUE_FOR_WINDOW])


DEADLINE_CAUSE = ("the attestation deadline passed: twelve hours after the receipt was issued no Bitcoin block had recorded "
                  "its hash, and this archive has no wallet to pay for a transaction of its own, so it started over under a new seed")


def _at_the_deadline(archive: "Archive", record: dict[str, Any], summary: PassSummary, now: int) -> None:
    """Twelve hours after issue with the proof still unconfirmed (paper S3.1, the attestation
    deadline). With an attestor, the archive's own transaction is asked for, at every pass until
    it can be made (an empty wallet or an unreachable explorer is named for the operator each
    time). With none, the default, the archive concludes that something went wrong and starts
    over: the receipt is reissued for cause at once (deposit.reissue, under the next block's
    pulse, so a pulse still naming the receipt's block makes the next pass try again; the dead
    receipt and whatever proof it has stay beside the replacement), and the summary carries the
    pair with its cause so the connector tells the depositor to run again and the operator sees it
    (the protocol's rule since 11 December 2026). A receipt already superseded is left alone."""
    attestation = record.get("attestation") or {"status": records.ATTESTATION_NONE}
    if record.get("superseded_by") or attestation["status"] != records.ATTESTATION_NONE or not attestation_overdue(record["arrival_unix"], now):
        return
    if archive.attestor is None:
        replacement = reissue(archive, record, DEADLINE_CAUSE)
        if replacement is not None:
            summary.reissued.append([record["receipt_hash"], replacement["receipt_hash"], records.REISSUE_FOR_DEADLINE])
        return
    try:
        reference = archive.attestor.attest(_receipt_digest(record))
    except AttestationUnavailable as exc:
        summary.attestation_problems.append(f"{record['receipt_hash']}: {exc}")
        return
    records.attestation_requested(record, reference, now)
    summary.attested.append(record["receipt_hash"])
    archive.deposits.put(record["receipt_hash"], record)


def _watch_attestation(archive: "Archive", record: dict[str, Any], summary: PassSummary, now: int) -> None:
    """The archive's own transaction, watched at every pass (paper S3.1: "watch the proof until it
    confirms, raising the fee if the transaction lags"): the first of its ids a block holds ends the
    watch with its proof grafted into the receipt's; one still waiting past the attestor's bump time
    is replaced at a higher fee, unless the receipt's proof has meanwhile confirmed through a
    calendar, when the money is better kept. An explorer that cannot be reached, or a replacement
    that cannot be made, is named for the operator and tried again at the next pass."""
    attestor = archive.attestor
    if attestor is None:
        return
    receipt_hash = record["receipt_hash"]
    digest = _receipt_digest(record)
    try:
        for reference in records.attestation_references(record):
            status = attestor.status(reference)
            if status.confirmed:
                _confirm_attestation(archive, record, reference, digest, summary, now)
                return
        proof_waiting = record["proof"]["status"] != records.PROOF_CONFIRMED
        if proof_waiting and now - record["attestation"]["unix"] >= attestor.bump_after_seconds:
            previous = record["attestation"]["reference"]
            replacement = attestor.bump(previous, digest)
            records.attestation_replaced(record, replacement, now)
            archive.deposits.put(receipt_hash, record)
            summary.attestations_replaced.append([receipt_hash, previous, replacement])
    except AttestationUnavailable as exc:
        summary.attestation_problems.append(f"{receipt_hash}: {exc}")


def _confirm_attestation(archive: "Archive", record: dict[str, Any], reference: str, digest: bytes, summary: PassSummary, now: int) -> None:
    """The confirmed transaction's branch, grafted into the receipt's stored proof (or stored as the
    proof when the calendars never gave one); the receipt's proof confirms at the block's time,
    read from the stored header chain when it reaches the block."""
    attested = archive.attestor.proof(reference, digest)
    receipt_hash = record["receipt_hash"]
    name = f"receipt-{receipt_hash}.ots"
    if record["proof"]["status"] != records.PROOF_CONFIRMED:
        stored = archive.proofs.get(name)
        try:
            proof = graft(stored, attested.branch) if stored is not None else proof_from_branch(attested.branch)
        except (ProofError, ValueError):
            summary.unreadable_proofs.append(name)                    # the stored proof did not read: the branch alone becomes the proof
            archive.proofs.put(name + ".unreadable", stored)
            proof = proof_from_branch(attested.branch)
        archive.proofs.put(name, proof)
        block_time = archive.headers.block_time(attested.height) if archive.headers.has(attested.height) else attested.block_time
        records.mark_proof(record, records.PROOF_CONFIRMED, attested.height, block_time)
        summary.receipts_confirmed.append(receipt_hash)
    records.attestation_confirmed(record, reference, attested.height, attested.block_time, now)
    archive.deposits.put(receipt_hash, record)
    summary.attestations_confirmed.append(receipt_hash)


def _receipt_digest(record: dict[str, Any]) -> bytes:
    """What the receipt's proof is for: the hash of the signed statement's bytes."""
    return sha256(enc(record["receipt"]["statement"]))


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
    report.findings = [check_witness(bundle, anchors), check_certificate_timestamp(bundle, anchors=anchors), check_ledger(bundle, anchors, None)]
    return report


BUNDLES_RENEWED_PER_PASS = 25


def _attach_renewals(archive: "Archive", summary: PassSummary) -> None:
    """A confirmed bundle is never rewritten by the pass, except once for each renewal that covers
    it (a sealed or failed one is rewritten every pass and picks the renewals up there): a few per
    pass, so a renewal over a large archive does not hold one pass for hours."""
    confirmed = [record["position"] for record in archive.renewals.confirmed()]
    if not confirmed:
        return
    for certificate_hash in archive.submissions.keys():
        if len(summary.bundles_renewed) >= BUNDLES_RENEWED_PER_PASS:
            return
        submission = archive.submissions.get(certificate_hash)
        if submission is None or submission["state"] != records.CONFIRMED or set(submission.get("renewals_attached") or []) >= set(confirmed):
            continue
        deposit = archive.deposits.get(submission["receipt_hash"])
        if deposit is None:
            continue
        write_submission_bundle(archive, deposit, submission)
        submission["renewals_attached"] = confirmed
        archive.submissions.put(certificate_hash, submission)
        summary.bundles_renewed.append(certificate_hash)


def _heads_confirmed(archive: "Archive", deposit: dict[str, Any], submission: dict[str, Any]) -> bool:
    """Both lines' covering heads have confirmed timestamp proofs."""
    for position in (deposit["ledger_position"], submission["ledger_position"]):
        head = archive.ledger.head_covering(position)
        if head is None or archive.head_confirmation(head.signed["statement"]["size"]) is None:
            return False
    return True
