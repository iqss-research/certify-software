"""Reading OpenTimestamps proofs (paper A.2, "Timestamp proof pi").

A proof file (.ots) holds the chain of hash operations that climbs from the digest of the
timestamped bytes to a calendar's or Bitcoin's attestation. Reading one offline tells us the
digest it is for and whether it carries a Bitcoin attestation (a block height, and the final
digest the operations reach, which is that block's Merkle root as the header carries it) or
only a calendar's pending promise. Whether the attestation really reaches the block, and the
block's time, are read off the stored header chain (headers.py) when the reader supplies it.

A renewal's timestamp (renewal.md) is read the other way round: it is a timestamp as a calendar
serves one, without the detached-file header, because that header admits only the hash operations
the file format names and a renewal's digest is taken under a successor function. The reader
supplies the digest the statement determines and the function's name, and the summary spells them.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation, TimeAttestation
from opentimestamps.core.op import OpSHA256
from opentimestamps.core.serialize import BytesDeserializationContext, BytesSerializationContext, DeserializationError
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp


class ProofError(ValueError):
    """Bytes that are not an OpenTimestamps proof."""


@dataclass(frozen=True)
class BitcoinAttestation:
    height: int                       # the block the attestation names
    digest: str                       # the proof's final digest there, as hex: the block's Merkle root in the header's byte order


@dataclass
class ProofSummary:
    digest: str                       # the 64-hex digest the proof is for
    hash_op: str                      # the hash operation the proof declares (must be sha256)
    bitcoin_heights: list[int] = field(default_factory=list)
    pending_calendars: list[str] = field(default_factory=list)
    bitcoin_attestations: list[BitcoinAttestation] = field(default_factory=list)    # by height, lowest first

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
    return _summarize(ProofSummary(digest=detached.file_digest.hex(), hash_op=detached.file_hash_op.TAG_NAME), detached.timestamp)


def read_bare_proof(data: bytes, digest: bytes, hash_name: str) -> ProofSummary:
    """A timestamp without the detached-file header, read from the digest the caller supplies (a
    renewal's, under the named successor function); the bytes must end where the timestamp ends."""
    try:
        context = BytesDeserializationContext(data)
        timestamp = Timestamp.deserialize(context, digest)
        context.assert_eof()
    except (DeserializationError, ValueError, IndexError, AssertionError) as exc:
        raise ProofError(f"not an OpenTimestamps timestamp: {exc}") from exc
    return _summarize(ProofSummary(digest=digest.hex(), hash_op=hash_name), timestamp)


def _summarize(summary: ProofSummary, timestamp: Timestamp) -> ProofSummary:
    for msg, attestation in timestamp.all_attestations():
        if isinstance(attestation, BitcoinBlockHeaderAttestation):
            summary.bitcoin_heights.append(attestation.height)
            summary.bitcoin_attestations.append(BitcoinAttestation(attestation.height, msg.hex()))
        elif isinstance(attestation, PendingAttestation):
            summary.pending_calendars.append(attestation.uri)
    summary.bitcoin_heights.sort()
    summary.bitcoin_attestations.sort(key=lambda a: (a.height, a.digest))
    summary.pending_calendars.sort()
    return summary


def make_pending_proof(digest: bytes, calendar_uri: str = "https://calendar.example.org") -> bytes:
    """A minimal proof with one pending calendar attestation, for tests and for a stand-in archive."""
    return _serialize_proof(digest, PendingAttestation(calendar_uri))


def make_bitcoin_proof(digest: bytes, height: int) -> bytes:
    """A minimal proof claiming a Bitcoin attestation at `height`, for tests and stand-ins only:
    it carries no operations climbing to the block, so nothing but a stand-in would accept it."""
    return _serialize_proof(digest, BitcoinBlockHeaderAttestation(height))


def make_bare_pending_proof(digest: bytes, calendar_uri: str = "https://calendar.example.org") -> bytes:
    """A renewal's timestamp with one pending calendar attestation, headerless, for tests and stand-ins."""
    return _serialize_bare(digest, PendingAttestation(calendar_uri))


def make_bare_bitcoin_proof(digest: bytes, height: int) -> bytes:
    """A headerless timestamp claiming a Bitcoin attestation at `height`, for tests and stand-ins only."""
    return _serialize_bare(digest, BitcoinBlockHeaderAttestation(height))


def _serialize_bare(digest: bytes, attestation: TimeAttestation) -> bytes:
    if not digest:
        raise ValueError("the digest is not empty")
    timestamp = Timestamp(digest)
    timestamp.attestations.add(attestation)
    ctx = BytesSerializationContext()
    timestamp.serialize(ctx)
    return ctx.getbytes()


def _serialize_proof(digest: bytes, attestation: TimeAttestation) -> bytes:
    if len(digest) != 32:
        raise ValueError("the digest is 32 bytes")
    timestamp = Timestamp(digest)
    timestamp.attestations.add(attestation)
    detached = DetachedTimestampFile(OpSHA256(), timestamp)
    ctx = BytesSerializationContext()
    detached.serialize(ctx)
    return ctx.getbytes()
