"""Findings 8 and 9: the public time marks (paper 4.1).

Finding 8: the timestamp proof pi is for the certificate's exact bytes; its confirmation.
Finding 9: the public random value is well formed and (with a stored header chain) real; the
receipt's proof is for the signed receipt; the arrival time sits inside the window; a
reissue for cause is checked when the receipt names one.
"""

from __future__ import annotations

from collections.abc import Mapping

from .. import constants
from ..bundle import Bundle, ReceiptView
from ..coherence import earliest_arrival
from ..enc import enc
from ..hashing import is_hex64, sha256_hex
from ..objects import SignedStatement
from ..report import Finding
from .context import short
from .proof_parts import check_proof


def check_certificate_timestamp(bundle: Bundle) -> Finding:
    finding = Finding(8)
    check_proof(finding, "8.1", "8.2", "The timestamp proof is for the certificate's exact bytes", bundle.certificate_proof,
                sha256_hex(bundle.certificate.raw_bytes), "the certificate")
    return finding


def check_dates(bundle: Bundle) -> Finding:
    finding = Finding(9)
    receipt = bundle.receipt
    _check_pulse_form(finding, receipt.freshness_pulse)
    finding.unevaluated("9.2", "The named block carries the named hash in the stored header chain",
                        "the bundle carries no Bitcoin header chain and no pinned block hash was given")
    check_proof(finding, "9.3", "9.4", "The receipt's timestamp proof is for the signed receipt's exact bytes", bundle.receipt_proof,
                sha256_hex(enc(receipt.statement)), "the signed receipt")
    finding.unevaluated("9.5", "The arrival time is sandwiched between the pulse and the confirmed receipt proof within the window",
                        _sandwich_note(receipt))
    _check_supersedes(finding, bundle)
    return finding


def _check_pulse_form(finding: Finding, pulse: object) -> None:
    well_formed = (isinstance(pulse, Mapping) and pulse.get("source") == constants.PULSE_SOURCE
                   and isinstance(pulse.get("height"), int) and not isinstance(pulse.get("height"), bool)
                   and pulse.get("height", -1) >= 0 and is_hex64(pulse.get("block_hash")))
    finding.check(well_formed, "9.1", "The public random value names a Bitcoin block by height and hash",
                  f"height {pulse.get('height')}" if isinstance(pulse, Mapping) else "", f"pulse {pulse!r}")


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


def _check_supersedes(finding: Finding, bundle: Bundle) -> None:
    """A receipt reissued for cause (paper S3.1; receipt.json `supersedes`): the successor's bundle
    carries the dead receipt with its proof; the dead receipt hashes to the hash the successor names
    and names the same deposit, uploader and predecessor; its proof is for its bytes. The cause (its
    confirmed time more than the window after its pulse) and the uniqueness of the successor need
    the header chain and the ledger snapshot, which the bundle does not carry."""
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
    check_proof(finding, "9.6c", "9.6d", "The superseded receipt's timestamp proof is for its exact bytes", bundle.superseded_receipt_proof,
                sha256_hex(enc(dead.statement)), "the superseded receipt")
    finding.unevaluated("9.6e", "The cause holds: the superseded receipt's proof confirmed more than the window after its pulse",
                        f"needs the pulse's block time from a stored header chain; the successor records the confirmed time {dead_time}")
    finding.unevaluated("9.6f", "No other successor names the superseded receipt", "needs the ledger snapshot")
