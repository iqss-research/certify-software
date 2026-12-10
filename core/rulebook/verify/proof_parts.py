"""A timestamp proof as two parts of a finding: is it for these bytes, and is it confirmed."""

from __future__ import annotations

from ..proofs import ProofError, read_proof
from ..report import Finding
from .context import short


def check_proof(finding: Finding, code: str, status_code: str, title: str, data: bytes | None,
                expected_digest: str, what: str) -> None:
    """Part `code`: the proof exists and is for `expected_digest`. Part `status_code`: its
    confirmation, which offline is unevaluated (pending, or confirmed at a block height whose
    time needs the stored header chain)."""
    if data is None:
        finding.failed(code, title, f"no timestamp proof for {what} in the bundle")
        return
    try:
        summary = read_proof(data)
    except ProofError as exc:
        finding.failed(code, title, str(exc))
        return
    if summary.hash_op != "sha256" or summary.digest != expected_digest:
        finding.failed(code, title, f"the proof is for digest {short(summary.digest)} ({summary.hash_op}), {what} hashes to {short(expected_digest)}")
        return
    finding.passed(code, title, f"the proof is for exactly these bytes ({short(expected_digest)})")
    if summary.status == "bitcoin":
        finding.unevaluated(status_code, "The proof's Bitcoin confirmation time can be read",
                            f"confirmed at block height {summary.bitcoin_heights[0]}; reading its time needs the stored header chain, which the bundle does not carry")
    elif summary.status == "pending":
        finding.unevaluated(status_code, "The proof is confirmed on the public record",
                            f"pending at {len(summary.pending_calendars)} calendar(s); not a failure")
    else:
        finding.failed(status_code, "The proof carries an attestation", "the proof carries no attestation at all")
