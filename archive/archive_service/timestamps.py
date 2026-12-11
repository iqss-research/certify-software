"""The timestamp service (paper A.2, "Timestamp proof pi"; Appendix B).

The archive submits a hash to the service the moment it signs, keeps the proof, and later
upgrades it until a Bitcoin attestation appears; a proof is confirmed once its block is six
confirmations deep, and its time is the block's. Two implementations: a stand-in the tests
control, and OpenTimestamps through its public calendars (a POST of the digest to
`<calendar>/digest`, an upgrade by GET of `<calendar>/timestamp/<commitment>`), with the
block's time read from the stored header chain when it reaches the block (headers.py), from
an Esplora-style explorer otherwise. An unreachable service at issue does not stop the
receipt: the submission is retried by the later pass.

A renewal's digest (renewal.py) is taken under a successor hash function the detached-file
header cannot name, so its timestamp is kept bare, as a calendar serves one: `stamp_bare` and
`upgrade_bare` are the same two steps from the digest the caller supplies.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol

from opentimestamps.core.notary import PendingAttestation
from opentimestamps.core.op import OpSHA256
from opentimestamps.core.serialize import BytesDeserializationContext, BytesSerializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp
from rulebook.proofs import ProofError, make_bare_bitcoin_proof, make_bare_pending_proof, make_bitcoin_proof, make_pending_proof, read_bare_proof, read_proof

if TYPE_CHECKING:
    from .headers import HeaderStore

DEFAULT_CALENDARS = (
    "https://alice.btc.calendar.opentimestamps.org",
    "https://bob.btc.calendar.opentimestamps.org",
    "https://finney.calendar.eternitywall.com",
)
CALENDAR_MEDIA_TYPE = "application/vnd.opentimestamps.v1"


class TimestampUnavailable(Exception):
    """The calendars, or the block explorer, could not be reached."""


@dataclass(frozen=True)
class Confirmation:
    height: int
    time: int


class TimestampService(Protocol):
    def stamp(self, digest: bytes) -> bytes: ...

    def upgrade(self, proof: bytes) -> tuple[bytes, Confirmation | None]: ...

    def stamp_bare(self, digest: bytes) -> bytes: ...

    def upgrade_bare(self, proof: bytes, digest: bytes, hash_name: str) -> tuple[bytes, Confirmation | None]: ...


class StandInTimestamps:
    """A timestamp service the tests control: every stamp is pending until the test confirms it."""

    def __init__(self):
        self.confirmations: dict[str, Confirmation] = {}
        self.available = True

    def stamp(self, digest: bytes) -> bytes:
        if not self.available:
            raise TimestampUnavailable("the stand-in timestamp service is switched off")
        return make_pending_proof(digest, "https://calendar.stand-in.example")

    def confirm(self, digest: bytes, height: int, time: int) -> None:
        self.confirmations[digest.hex()] = Confirmation(height, time)

    def upgrade(self, proof: bytes) -> tuple[bytes, Confirmation | None]:
        summary = read_proof(proof)
        confirmation = self.confirmations.get(summary.digest)
        if confirmation is None:
            return proof, None
        return make_bitcoin_proof(bytes.fromhex(summary.digest), confirmation.height), confirmation

    def stamp_bare(self, digest: bytes) -> bytes:
        if not self.available:
            raise TimestampUnavailable("the stand-in timestamp service is switched off")
        return make_bare_pending_proof(digest, "https://calendar.stand-in.example")

    def upgrade_bare(self, proof: bytes, digest: bytes, hash_name: str) -> tuple[bytes, Confirmation | None]:
        read_bare_proof(proof, digest, hash_name)            # ProofError when the stored timestamp does not read
        confirmation = self.confirmations.get(digest.hex())
        if confirmation is None:
            return proof, None
        return make_bare_bitcoin_proof(digest, confirmation.height), confirmation


class OpenTimestampsService:
    """OpenTimestamps into Bitcoin through public calendars (network)."""

    def __init__(self, calendars: tuple[str, ...] = DEFAULT_CALENDARS, explorer_url: str = "https://blockstream.info/api",
                 timeout: float = 15.0, headers: "HeaderStore | None" = None):
        self.calendars = tuple(c.rstrip("/") for c in calendars)
        self.explorer_url = explorer_url.rstrip("/")
        self.timeout = timeout
        self.headers = headers

    def stamp(self, digest: bytes) -> bytes:
        detached = DetachedTimestampFile(OpSHA256(), Timestamp(digest))
        failures = []
        for calendar in self.calendars:
            try:
                detached.timestamp.merge(self._submit(calendar, digest))
            except TimestampUnavailable as exc:
                failures.append(str(exc))
        if len(failures) == len(self.calendars):
            raise TimestampUnavailable("no calendar accepted the hash: " + "; ".join(failures))
        return _readable(_serialize(detached))

    def upgrade(self, proof: bytes) -> tuple[bytes, Confirmation | None]:
        """Ask each calendar that promised an attestation for its continuation, and graft it onto
        the node of the proof that carries the promise: the calendar's answer continues from that
        node's commitment, not from the digest at the root."""
        detached = _parse(proof)
        for node in list(_nodes(detached.timestamp)):
            for attestation in list(node.attestations):
                if isinstance(attestation, PendingAttestation):
                    try:
                        node.merge(self._fetch_upgrade(attestation.uri.rstrip("/"), node.msg))
                    except TimestampUnavailable:
                        continue
        try:
            data = _readable(_serialize(detached))
        except TimestampUnavailable:
            return proof, None                       # the merged answers do not read back: keep the stored proof, try again later
        summary = read_proof(data)
        if not summary.bitcoin_heights:
            return data, None
        height = summary.bitcoin_heights[0]
        return data, Confirmation(height, self._block_time(height))

    def stamp_bare(self, digest: bytes) -> bytes:
        """A renewal's timestamp: the calendars' answers merged from the digest, kept without a header."""
        timestamp = Timestamp(digest)
        failures = []
        for calendar in self.calendars:
            try:
                timestamp.merge(self._submit(calendar, digest))
            except TimestampUnavailable as exc:
                failures.append(str(exc))
        if len(failures) == len(self.calendars):
            raise TimestampUnavailable("no calendar accepted the digest: " + "; ".join(failures))
        return _readable_bare(_serialize_bare(timestamp), digest)

    def upgrade_bare(self, proof: bytes, digest: bytes, hash_name: str) -> tuple[bytes, Confirmation | None]:
        """As `upgrade`, for a bare timestamp read from the digest the caller supplies."""
        timestamp = _parse_bare(proof, digest)
        for node in list(_nodes(timestamp)):
            for attestation in list(node.attestations):
                if isinstance(attestation, PendingAttestation):
                    try:
                        node.merge(self._fetch_upgrade(attestation.uri.rstrip("/"), node.msg))
                    except TimestampUnavailable:
                        continue
        try:
            data = _readable_bare(_serialize_bare(timestamp), digest)
        except TimestampUnavailable:
            return proof, None
        summary = read_bare_proof(data, digest, hash_name)
        if not summary.bitcoin_heights:
            return data, None
        height = summary.bitcoin_heights[0]
        return data, Confirmation(height, self._block_time(height))

    # ---- the calendar protocol -------------------------------------------------------------------

    def _submit(self, calendar: str, digest: bytes) -> Timestamp:
        body = self._request(calendar + "/digest", data=digest)
        return Timestamp.deserialize(BytesDeserializationContext(body), digest)

    def _fetch_upgrade(self, calendar: str, commitment: bytes) -> Timestamp:
        body = self._request(calendar + "/timestamp/" + commitment.hex())
        return Timestamp.deserialize(BytesDeserializationContext(body), commitment)

    def _request(self, url: str, data: bytes | None = None) -> bytes:
        request = urllib.request.Request(url, data=data, headers={"Accept": CALENDAR_MEDIA_TYPE, "User-Agent": "archive-service"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return response.read()
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise TimestampUnavailable(f"{url}: {exc}") from exc

    def _block_time(self, height: int) -> int:
        if self.headers is not None and self.headers.has(height):
            return self.headers.block_time(height)
        try:
            block_hash = self._request(f"{self.explorer_url}/block-height/{height}").decode("utf-8").strip()
            block: dict[str, Any] = json.loads(self._request(f"{self.explorer_url}/block/{block_hash}").decode("utf-8"))
            return int(block["timestamp"])
        except (ValueError, KeyError) as exc:
            raise TimestampUnavailable(f"cannot read the time of block {height}: {exc}") from exc


def graft(proof: bytes, branch: Timestamp) -> bytes:
    """A stored proof with a branch from its own digest merged in: the archive's own attestation
    (attest.py) climbing from the receipt's digest through its transaction to the block, kept beside
    the calendars' promises, so the proof reads as a calendar's would. ProofError when the stored
    proof does not read; TimestampUnavailable when the result would not; ValueError for a branch
    from another digest."""
    detached = _parse(proof)
    if detached.timestamp.msg != branch.msg:
        raise ValueError("the branch starts from a different digest than the stored proof")
    detached.timestamp.merge(branch)
    return _readable(_serialize(detached))


def proof_from_branch(branch: Timestamp) -> bytes:
    """A proof file holding the branch alone, for a receipt the calendars never accepted (its
    stored proof is missing) whose own attestation confirmed."""
    return _readable(_serialize(DetachedTimestampFile(OpSHA256(), branch)))


def _nodes(timestamp: Timestamp):
    """Every node of a proof's tree, the root first: each carries a message and, at the leaves, attestations."""
    yield timestamp
    for child in timestamp.ops.values():
        yield from _nodes(child)


def _parse(proof: bytes) -> DetachedTimestampFile:
    try:
        return DetachedTimestampFile.deserialize(BytesDeserializationContext(proof))
    except Exception as exc:  # the library raises several kinds for malformed bytes
        raise ProofError(f"not an OpenTimestamps proof: {exc}") from exc


def _serialize(detached: DetachedTimestampFile) -> bytes:
    context = BytesSerializationContext()
    detached.serialize(context)
    return context.getbytes()


def _readable(data: bytes) -> bytes:
    """A proof is stored only if it reads back whole; on 27 September 2026 a calendar's answer
    merged into bytes the reader rejected ('trailing garbage'), and the stored file stopped every
    later pass."""
    try:
        _parse(data)
    except ProofError as exc:
        raise TimestampUnavailable(f"the calendars' answers did not combine into a readable proof: {exc}") from exc
    return data


def _parse_bare(proof: bytes, digest: bytes) -> Timestamp:
    try:
        context = BytesDeserializationContext(proof)
        timestamp = Timestamp.deserialize(context, digest)
        context.assert_eof()
        return timestamp
    except Exception as exc:  # the library raises several kinds for malformed bytes
        raise ProofError(f"not an OpenTimestamps timestamp: {exc}") from exc


def _serialize_bare(timestamp: Timestamp) -> bytes:
    context = BytesSerializationContext()
    timestamp.serialize(context)
    return context.getbytes()


def _readable_bare(data: bytes, digest: bytes) -> bytes:
    try:
        _parse_bare(data, digest)
    except ProofError as exc:
        raise TimestampUnavailable(f"the calendars' answers did not combine into a readable timestamp: {exc}") from exc
    return data
