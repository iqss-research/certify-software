"""A timestamp proof as two parts of a finding: is it for these bytes, and is it confirmed. A
renewal's headerless timestamp (renewal.md) has the same two parts from the digest the reader
computes."""

from __future__ import annotations

from ..proofs import ProofError, ProofSummary, read_bare_proof, read_proof
from ..report import Finding
from .chain import StoredChain, when
from .context import short


def check_proof(finding: Finding, code: str, status_code: str, title: str, data: bytes | None,
                expected_digest: str, what: str, chain: StoredChain | None = None) -> int | None:
    """Part `code`: the proof exists and is for `expected_digest`. Part `status_code`: its
    confirmation. Without a stored header chain that part is unevaluated (pending, or confirmed at
    a block height whose time needs the chain); with one, a Bitcoin attestation is confirmed when
    the proof's final digest is the Merkle root of the block at the attested height in the chain,
    and the block's time is the proof's confirmed time, which is returned (None otherwise)."""
    if data is None:
        finding.failed(code, title, f"no timestamp proof for {what} in the bundle")
        return None
    try:
        summary = read_proof(data)
    except ProofError as exc:
        finding.failed(code, title, str(exc))
        return None
    if summary.hash_op != "sha256" or summary.digest != expected_digest:
        finding.failed(code, title, f"the proof is for digest {short(summary.digest)} ({summary.hash_op}), {what} hashes to {short(expected_digest)}")
        return None
    finding.passed(code, title, f"the proof is for exactly these bytes ({short(expected_digest)})")
    return _status_part(finding, status_code, summary, chain)


def check_bare_proof(finding: Finding, code: str, status_code: str, title: str, data: bytes | None, digest: bytes, hash_name: str,
                     what: str, chain: StoredChain | None = None) -> int | None:
    """The same two parts for a headerless timestamp (a renewal's): it reads from the digest the
    reader computed under the named function, and its confirmation is judged as above. Such a
    timestamp names no digest of its own, so whether it is for these bytes is shown by the climb
    from the digest ending in a real block (the status part), not by a header."""
    if data is None:
        finding.failed(code, title, f"no timestamp for {what} in the bundle")
        return None
    try:
        summary = read_bare_proof(data, digest, hash_name)
    except ProofError as exc:
        finding.failed(code, title, str(exc))
        return None
    finding.passed(code, title, f"the timestamp reads from the {hash_name} digest of exactly these bytes ({short(digest.hex())}); "
                                "it names no digest of its own, so the confirmation part shows whether the climb from this digest ends in a real block")
    return _status_part(finding, status_code, summary, chain)


def _status_part(finding: Finding, status_code: str, summary: ProofSummary, chain: StoredChain | None) -> int | None:
    if summary.status == "bitcoin":
        if chain is None:
            finding.unevaluated(status_code, "The proof's Bitcoin confirmation time can be read",
                                f"confirmed at block height {summary.bitcoin_heights[0]}; reading its time needs the stored header chain, which the bundle does not carry")
            return None
        return _confirm_against_chain(finding, status_code, summary, chain)
    if summary.status == "pending":
        finding.unevaluated(status_code, "The proof is confirmed on the public record",
                            f"pending at {len(summary.pending_calendars)} calendar(s); not a failure")
    else:
        finding.failed(status_code, "The proof carries an attestation", "the proof carries no attestation at all")
    return None


def _confirm_against_chain(finding: Finding, status_code: str, summary, chain: StoredChain) -> int | None:
    """Every Bitcoin attestation the chain reaches must end in that block's Merkle root; the
    earliest such block dates the proof. An attestation beyond the chain's tip cannot be judged."""
    title = "The proof's Bitcoin attestation reaches the block it names in the stored chain"
    confirmed: tuple[int, int] | None = None
    beyond: list[int] = []
    for attestation in summary.bitcoin_attestations:
        if not chain.has(attestation.height):
            beyond.append(attestation.height)
            continue
        root = chain.merkle_root(attestation.height).hex()
        if root != attestation.digest:
            finding.failed(status_code, title, f"the proof's final digest {short(attestation.digest)} is not the Merkle root of block "
                                               f"{attestation.height} in the stored chain ({short(root)})")
            return None
        if confirmed is None:
            confirmed = (attestation.height, chain.block_time(attestation.height))
    if confirmed is None:
        finding.unevaluated(status_code, "The proof's Bitcoin confirmation time can be read",
                            f"confirmed at block height {beyond[0]}; {chain.beyond(beyond[0])}")
        return None
    height, block_time = confirmed
    finding.passed(status_code, title, f"confirmed at block height {height}: the proof's final digest is that block's Merkle root; "
                                       f"block time {when(block_time)}; {chain.standing(height)}")
    return block_time
