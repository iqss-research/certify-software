"""Reading OpenTimestamps proofs (paper A.2, "Timestamp proof pi").

A proof file (.ots) holds the chain of hash operations that climbs from the digest of the
timestamped bytes to a calendar's or Bitcoin's attestation. Reading one offline tells us the
digest it is for and whether it carries a Bitcoin attestation (a block height) or only a
calendar's pending promise. Reading the block's time needs the stored header chain, which the
bundle does not yet carry, so a confirmed proof still reports its height as unevaluated.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation, TimeAttestation
from opentimestamps.core.op import OpSHA256
from opentimestamps.core.serialize import BytesDeserializationContext, BytesSerializationContext, DeserializationError
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp


class ProofError(ValueError):
    """Bytes that are not an OpenTimestamps proof."""


@dataclass
class ProofSummary:
    digest: str                       # the 64-hex digest the proof is for
    hash_op: str                      # the hash operation the proof declares (must be sha256)
    bitcoin_heights: list[int] = field(default_factory=list)
    pending_calendars: list[str] = field(default_factory=list)

    @property
    def status(self) -> str:
        if self.bitcoin_heights:
            return "bitcoin"
        if self.pending_calendars:
            return "pending"
        return "none"


def read_proof(data: bytes) -> ProofSummary:
    try:
        detached = DetachedTimestampFile.deserialize(BytesDeserializationContext(data))
    except (DeserializationError, ValueError, IndexError, AssertionError) as exc:
        raise ProofError(f"not an OpenTimestamps proof: {exc}") from exc
    summary = ProofSummary(digest=detached.file_digest.hex(), hash_op=detached.file_hash_op.TAG_NAME)
    for _msg, attestation in detached.timestamp.all_attestations():
        if isinstance(attestation, BitcoinBlockHeaderAttestation):
            summary.bitcoin_heights.append(attestation.height)
        elif isinstance(attestation, PendingAttestation):
            summary.pending_calendars.append(attestation.uri)
    summary.bitcoin_heights.sort()
    summary.pending_calendars.sort()
    return summary


def make_pending_proof(digest: bytes, calendar_uri: str = "https://calendar.example.org") -> bytes:
    """A minimal proof with one pending calendar attestation, for tests and for a stand-in archive."""
    return _serialize_proof(digest, PendingAttestation(calendar_uri))


def make_bitcoin_proof(digest: bytes, height: int) -> bytes:
    """A minimal proof claiming a Bitcoin attestation at `height`, for tests and stand-ins only:
    it carries no operations climbing to the block, so nothing but a stand-in would accept it."""
    return _serialize_proof(digest, BitcoinBlockHeaderAttestation(height))


def _serialize_proof(digest: bytes, attestation: TimeAttestation) -> bytes:
    if len(digest) != 32:
        raise ValueError("the digest is 32 bytes")
    timestamp = Timestamp(digest)
    timestamp.attestations.add(attestation)
    detached = DetachedTimestampFile(OpSHA256(), timestamp)
    ctx = BytesSerializationContext()
    detached.serialize(ctx)
    return ctx.getbytes()
