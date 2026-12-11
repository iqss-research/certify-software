"""An OpenTimestamps proof from a transaction to its block (paper A.2, the timestamp proof pi;
S3.1, the attestation deadline).

When the archive's own transaction confirms, the receipt's digest sits inside the transaction's
bytes, the transaction's id is the double SHA-256 of those bytes, the block's Merkle path climbs
from the id to the root, and the root is in the block's header. Written as OpenTimestamps
operations (prepend, append, SHA-256) ending in a Bitcoin block-header attestation at the
block's height, the climb has the shape a calendar's proof has, so the rule book reads it
(rulebook.proofs) and the checker evaluates it against the stored header chain exactly as a
calendar's: the final digest must be the Merkle root the header at that height carries.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

from bitcoin.core import CTransaction
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
from opentimestamps.core.op import OpAppend, OpPrepend, OpSHA256
from opentimestamps.core.timestamp import Timestamp

DIGEST_BYTES = 32


class ProofBuildError(ValueError):
    """The transaction, the Merkle path or the block do not fit together."""


def proof_to_block(digest: bytes, stripped_tx: bytes, merkle_path: Sequence[bytes], position: int, height: int) -> Timestamp:
    """The climb from `digest` to the block at `height`: through the transaction's bytes without
    witness (the digest's first occurrence), its id, then the Merkle path (each sibling, as the
    chain carries it, on the side `position` says), to the root. Returns the root timestamp,
    whose leaf carries the attestation."""
    if len(digest) != DIGEST_BYTES:
        raise ProofBuildError("a commitment is 32 bytes")
    at = stripped_tx.find(digest)
    if at < 0:
        raise ProofBuildError("the transaction's bytes do not carry the digest")
    root = Timestamp(digest)
    node = root.ops.add(OpPrepend(stripped_tx[:at])) if at else root
    suffix = stripped_tx[at + DIGEST_BYTES:]
    if suffix:
        node = node.ops.add(OpAppend(suffix))
    node = _sha256d(node)
    for sibling in merkle_path:
        if len(sibling) != DIGEST_BYTES:
            raise ProofBuildError("a Merkle path is made of 32-byte hashes")
        node = node.ops.add(OpPrepend(sibling) if position & 1 else OpAppend(sibling))
        node = _sha256d(node)
        position >>= 1
    node.attestations.add(BitcoinBlockHeaderAttestation(height))
    return root


def merkle_root_reached(proof: Timestamp) -> bytes:
    """The final digest at the proof's Bitcoin attestation: what must equal the block's Merkle root."""
    for msg, attestation in proof.all_attestations():
        if isinstance(attestation, BitcoinBlockHeaderAttestation):
            return msg
    raise ProofBuildError("the proof carries no Bitcoin attestation")


def strip_witness(raw: bytes) -> bytes:
    """A transaction's bytes without its witness: what its id hashes."""
    try:
        return CTransaction.deserialize(raw).serialize(params={"include_witness": False})
    except Exception as exc:                      # the library raises several kinds for malformed bytes
        raise ProofBuildError(f"not a transaction: {exc}") from exc


def txid_of(stripped_tx: bytes) -> str:
    """The id as explorers spell it: the double SHA-256 of the bytes without witness, reversed, as hex."""
    return hashlib.sha256(hashlib.sha256(stripped_tx).digest()).digest()[::-1].hex()


def _sha256d(node: Timestamp) -> Timestamp:
    return node.ops.add(OpSHA256()).ops.add(OpSHA256())
