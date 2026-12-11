"""Findings 8 and 9: the public time marks (paper 4.1).

Finding 8: the timestamp proof pi is for the certificate's exact bytes; its confirmation; and
the renewals under a successor hash function the bundle is under (verify/renewal.py, part 8.3).
Finding 9: the public random value is well formed and (with a stored header chain) real; the
receipt's proof is for the signed receipt; the arrival time sits inside the window; a
reissue for cause is checked when the receipt names one.

With the stored header chain the reader supplies (verify/chain.py), the parts that read a
block are evaluated: the named block carries the named hash (9.2), each proof's attestation
reaches its block (8.2, 9.4, 9.6d), the arrival time is sandwiched between the two block times
inside the window (9.5), and a reissue's cause holds (9.6e). Without it they stay unevaluated.
"""

from __future__ import annotations

from collections.abc import Mapping

from .. import constants
from ..bundle import Bundle, ReceiptView
from ..coherence import earliest_arrival, window_problems
from ..enc import enc
from ..hashing import is_hex64, sha256_hex
from ..objects import SignedStatement
from ..report import Finding
from .chain import StoredChain, when
from .context import short
from .keys import TrustAnchors
from .proof_parts import check_proof
from .renewal import check_renewals


def check_certificate_timestamp(bundle: Bundle, chain: StoredChain | None = None, anchors: TrustAnchors | None = None) -> Finding:
    finding = Finding(8)
    check_proof(finding, "8.1", "8.2", "The timestamp proof is for the certificate's exact bytes", bundle.certificate_proof,
                sha256_hex(bundle.certificate.raw_bytes), "the certificate", chain)
    check_renewals(finding, bundle, chain, anchors)
    return finding


def check_dates(bundle: Bundle, chain: StoredChain | None = None) -> Finding:
    finding = Finding(9)
    receipt = bundle.receipt
    well_formed = _check_pulse_form(finding, receipt.freshness_pulse)
    pulse_time = _check_pulse_in_chain(finding, receipt.freshness_pulse, well_formed, chain)
    confirmed_time = check_proof(finding, "9.3", "9.4", "The receipt's timestamp proof is for the signed receipt's exact bytes", bundle.receipt_proof,
                                 sha256_hex(enc(receipt.statement)), "the signed receipt", chain)
    _check_sandwich(finding, receipt, pulse_time, confirmed_time, chain)
    _check_supersedes(finding, bundle, chain)
    return finding


def _check_pulse_form(finding: Finding, pulse: object) -> bool:
    well_formed = (isinstance(pulse, Mapping) and pulse.get("source") == constants.PULSE_SOURCE
                   and isinstance(pulse.get("height"), int) and not isinstance(pulse.get("height"), bool)
                   and pulse.get("height", -1) >= 0 and is_hex64(pulse.get("block_hash")))
    return finding.check(well_formed, "9.1", "The public random value names a Bitcoin block by height and hash",
                         f"height {pulse.get('height')}" if isinstance(pulse, Mapping) else "", f"pulse {pulse!r}")


def _check_pulse_in_chain(finding: Finding, pulse: object, well_formed: bool, chain: StoredChain | None) -> int | None:
    """9.2: the block at the pulse's height carries the pulse's hash in the stored chain. Returns
    that block's time when it does, None otherwise."""
    title = "The named block carries the named hash in the stored header chain"
    if chain is None:
        finding.unevaluated("9.2", title, "the bundle carries no Bitcoin header chain and no pinned block hash was given")
        return None
    if not well_formed:
        finding.unevaluated("9.2", title, "the public random value is not well formed (9.1)")
        return None
    height, named = pulse["height"], pulse["block_hash"]
    if not chain.has(height):
        finding.unevaluated("9.2", title, chain.beyond(height))
        return None
    stored = chain.block_hash(height)
    if not finding.check(stored == named, "9.2", title, f"block {height} carries {short(named)}; {chain.standing(height)}",
                         f"block {height} in the stored chain hashes to {short(stored)}, the receipt names {short(named)}"):
        return None
    return chain.block_time(height)


def _check_sandwich(finding: Finding, receipt: ReceiptView, pulse_time: int | None, confirmed_time: int | None,
                    chain: StoredChain | None) -> None:
    """9.5: t_beta - 2h <= t_arr <= t_D + 2h and t_D - t_beta <= C_time (rulebook.coherence), from the
    two block times the stored chain gave 9.2 and 9.4; unevaluated while either is missing."""
    title = "The arrival time is sandwiched between the pulse and the confirmed receipt proof within the window"
    if chain is None:
        finding.unevaluated("9.5", title, _sandwich_note(receipt))
        return
    if pulse_time is None:
        finding.unevaluated("9.5", title, "the pulse's block time is not established (9.2)")
        return
    if confirmed_time is None:
        finding.unevaluated("9.5", title, "the receipt proof's confirmed time is not established (9.4)")
        return
    problems = window_problems(pulse_time, receipt.arrival_unix, confirmed_time)
    finding.check(not problems, "9.5", title,
                  f"pulse block time {when(pulse_time)}, arrival {when(receipt.arrival_unix)}, confirmed {when(confirmed_time)}: "
                  f"the span is {confirmed_time - pulse_time} s of the {constants.C_TIME_SECONDS} allowed", "; ".join(problems))


def _sandwich_note(receipt: ReceiptView) -> str:
    """Why the sandwich cannot be judged offline, plus provisional arithmetic when the archive
    itself asserted the block's time (an assertion, never evidence)."""
    note = "needs the block time of the pulse and the receipt proof's confirmed time"
    if receipt.pulse_asserted_time is None:
        return note
    lower = earliest_arrival(receipt.pulse_asserted_time)
    return note + (f"; provisional arithmetic from the archive's own asserted block time {receipt.pulse_asserted_time}: "
                   f"arrival {receipt.arrival_unix} is {'not ' if receipt.arrival_unix < lower else ''}at or after t_beta - 2h ({lower}); "
                   "no verdict, since an asserted time is not evidence")


def _check_supersedes(finding: Finding, bundle: Bundle, chain: StoredChain | None = None) -> None:
    """A receipt reissued for cause (paper S3.1; receipt.json `supersedes`): the successor's bundle
    carries the dead receipt with its proof; the dead receipt hashes to the hash the successor names
    and names the same deposit, uploader and predecessor; its proof is for its bytes. The cause is
    judged from the stored header chain when the reader supplies one: a confirmed time in the
    field means the proof confirmed more than the window after its pulse; null means the archive
    started over at the attestation deadline, when no block had recorded the receipt (then the
    bundle may carry no proof at all, since no calendar had accepted one). The uniqueness of the
    successor needs the ledger snapshot."""
    receipt = bundle.receipt
    if receipt.supersedes is None:
        finding.passed("9.6", "The receipt was not reissued for cause", "no supersedes field")
        return
    dead_hash, dead_time = receipt.supersedes
    dead = bundle.superseded_receipt
    if dead is None:
        finding.failed("9.6", "The superseded receipt is carried beside the successor",
                       f"the receipt supersedes {short(dead_hash)}, and the bundle does not carry that receipt (a missing piece, not a mismatch)")
        return
    document_hash = SignedStatement(dead.statement, dead.signatures.ed25519, dead.signatures.mldsa87).document_hash()
    finding.check(document_hash == dead_hash, "9.6a", "The superseded receipt hashes to the hash the successor names",
                  short(dead_hash), f"the carried receipt hashes to {short(document_hash)}, the successor names {short(dead_hash)}")
    same = (dead.id, dead.uploader, dead.predecessor) == (receipt.id, receipt.uploader, receipt.predecessor)
    finding.check(same, "9.6b", "The superseded receipt names the same deposit, uploader and predecessor", "",
                  f"superseded: {dead.id[:8]}…/{dead.uploader}/{dead.predecessor}; successor: {receipt.id[:8]}…/{receipt.uploader}/{receipt.predecessor}")
    if dead_time is None and bundle.superseded_receipt_proof is None:
        finding.unevaluated("9.6c", "The superseded receipt's timestamp proof is for its exact bytes",
                            "no proof is carried: no calendar had accepted the superseded receipt by the attestation deadline, so there is none to read")
        finding.unevaluated("9.6d", "The superseded receipt's proof is confirmed on the public record", "no proof to read")
        confirmed_time = None
    else:
        confirmed_time = check_proof(finding, "9.6c", "9.6d", "The superseded receipt's timestamp proof is for its exact bytes", bundle.superseded_receipt_proof,
                                     sha256_hex(enc(dead.statement)), "the superseded receipt", chain)
    if dead_time is None:
        _check_deadline_cause(finding, dead, confirmed_time, chain)
    else:
        _check_cause(finding, dead, dead_time, confirmed_time, chain)
    finding.unevaluated("9.6f", "No other successor names the superseded receipt", "needs the ledger snapshot")


def _check_deadline_cause(finding: Finding, dead: ReceiptView, confirmed_time: int | None, chain: StoredChain | None) -> None:
    """9.6e for a receipt the archive abandoned at the attestation deadline (supersedes with a null
    time): the archive started over because twelve hours after the receipt's arrival no block had
    recorded it. A carried proof whose block the stored chain confirms within the deadline
    contradicts the cause; one that names no block, or a later one, does not. The arrival is the
    receipt's own assertion, read as such."""
    title = "The cause holds: no block recorded the superseded receipt within the attestation deadline of its arrival"
    recorded = "the successor records no confirmed time: the receipt was abandoned at the attestation deadline"
    if chain is None:
        finding.unevaluated("9.6e", title, f"needs the stored header chain to date the carried proof, if any; {recorded}")
        return
    if confirmed_time is None:
        finding.unevaluated("9.6e", title, f"the carried proof names no block the stored chain confirms, so whether one came later cannot be judged; {recorded}")
        return
    span = confirmed_time - dead.arrival_unix
    deadline = constants.ATTESTATION_DEADLINE_SECONDS
    finding.check(span > deadline, "9.6e", title,
                  f"the superseded receipt's proof confirmed {span} s after its asserted arrival, past the deadline of {deadline} s; {recorded}",
                  f"the superseded receipt's proof confirmed {span} s after its asserted arrival, within the deadline of {deadline} s: no cause to start over")


def _check_cause(finding: Finding, dead: ReceiptView, dead_time: object, confirmed_time: int | None, chain: StoredChain | None) -> None:
    """9.6e: the dead receipt's own t_D - t_beta exceeds C_time, from the stored chain's block times."""
    title = "The cause holds: the superseded receipt's proof confirmed more than the window after its pulse"
    recorded = f"the successor records the confirmed time {dead_time}"
    if chain is None:
        finding.unevaluated("9.6e", title, f"needs the pulse's block time from a stored header chain; {recorded}")
        return
    pulse = dead.freshness_pulse
    height = pulse.get("height") if isinstance(pulse, Mapping) else None
    if not isinstance(height, int) or isinstance(height, bool) or not chain.has(height) or chain.block_hash(height) != pulse.get("block_hash"):
        finding.unevaluated("9.6e", title, f"the superseded receipt's pulse block is not in the stored chain under the named hash; {recorded}")
        return
    if confirmed_time is None:
        finding.unevaluated("9.6e", title, f"the superseded receipt proof's confirmed time is not established (9.6d); {recorded}")
        return
    span = confirmed_time - chain.block_time(height)
    aside = "" if dead_time == confirmed_time else f"; {recorded}, the chain says {confirmed_time}"
    finding.check(span > constants.C_TIME_SECONDS, "9.6e", title, f"the span is {span} s, more than the window of {constants.C_TIME_SECONDS}{aside}",
                  f"the span is {span} s, within the window of {constants.C_TIME_SECONDS}: no cause for a reissue{aside}")
