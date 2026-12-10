"""A receipt's timestamp proof, stamped once (paper 3.1; Appendix B).

Two threads can reach a receipt whose proof is still missing: the deposit itself, right after
its ledger line is written, and the later pass, which stamps any receipt the calendars refused
at deposit. On 10 November 2026 they reached one receipt in the same second, both wrote its
proof file, and the file that landed was one proof with the tail of the other; the gate then
refused the author's certificate for a fault that was the archive's own. Both now stamp through
`stamp_receipt`, under the archive's stamping lock and after reading the record afresh: whoever
comes second finds the proof pending and stamps nothing.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from rulebook.enc import enc
from rulebook.hashing import sha256

from . import records
from .timestamps import TimestampUnavailable

if TYPE_CHECKING:
    from .service import Archive


def stamp_receipt(archive: "Archive", record: dict[str, Any]) -> dict[str, Any]:
    """Stamp the receipt's signed statement unless its record, read afresh under the lock, already
    carries a proof; a calendar that cannot be reached leaves the proof missing for the next pass.
    Returns the record as the archive now holds it, and copies its proof into `record`."""
    receipt_hash = record["receipt_hash"]
    with archive.stamping:
        current = archive.deposits.get(receipt_hash) or record
        if current["proof"]["status"] == records.PROOF_NONE:
            try:
                proof = archive.timestamps.stamp(sha256(enc(current["receipt"]["statement"])))
            except TimestampUnavailable:
                proof = None
            if proof is not None:
                archive.proofs.put(f"receipt-{receipt_hash}.ots", proof)
                records.mark_proof(current, records.PROOF_PENDING)
                archive.deposits.put(receipt_hash, current)
    record["proof"] = current["proof"]
    return current
