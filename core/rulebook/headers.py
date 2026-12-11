"""The stored chain of Bitcoin block headers (paper S8, "How the evidence ages"; finding 9).

A block header is 80 bytes: the version, the hash of the block before it, the Merkle root of its
transactions, its time, its difficulty target in compact form (`bits`) and a nonce. Its hash is
SHA-256 applied twice. A chain file holds headers as fixed 80-byte records in height order,
usually from the first block (height 0); a reader who holds the whole chain checks every
certificate's dates with no network, once for all certificates.

What makes a stored chain evidence (paper S8, "Trust root and pinned block"): each header names
its predecessor by hash (continuity); each header's hash meets the target its own `bits` field
states (proof of work); and the `bits` field follows Bitcoin's own difficulty rule, the same
target throughout each period of 2016 blocks and a new target at each period's start computed
from the time the last period took, so that a forged chain would cost real work rather than the
least work the rules allow. The chain passes through the block hash the reader pins beside the
trust root; blocks after the pinned one are provisional until a later pin confirms them.

A chain's first block says which network it is: Bitcoin itself, whose easiest target is
`0x1d00ffff`, or the signet test network, whose easiest target is `0x1e0377ae` and whose rule is
otherwise the same; the difficulty rule is applied with that network's limit (10 December 2026,
so that an archive on signet, for trials, stores and checks a chain the same way). A chain that
does not start at the first block is taken for Bitcoin's.

Nothing here touches the network: the archive fetches and stores the chain (its own module), and
the checker reads the file the reader gives it.
"""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

HEADER_BYTES = 80
RETARGET_INTERVAL = 2016                            # blocks per difficulty period
TARGET_TIMESPAN_SECONDS = 14 * 24 * 60 * 60         # the two weeks a period is meant to take
MAX_TARGET = 0x00000000FFFF0000000000000000000000000000000000000000000000000000     # Bitcoin's easiest target (bits 0x1d00ffff)
MAX_BITS = 0x1D00FFFF


@dataclass(frozen=True)
class Network:
    """A chain the rule book knows, by its first block: its name and the easiest target its rules allow."""
    name: str
    genesis_hash: str
    max_bits: int

    @property
    def max_target(self) -> int:
        return target_from_bits(self.max_bits)


MAINNET = Network("mainnet", "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f", MAX_BITS)
SIGNET = Network("signet", "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6", 0x1E0377AE)
NETWORKS = (MAINNET, SIGNET)


def network_of(genesis: bytes | None) -> Network:
    """The network whose first block the header is; Bitcoin's when no first block is in hand (a
    chain starting later) or the block is not one of the known first blocks."""
    if genesis is not None:
        first = block_hash(genesis)
        for network in NETWORKS:
            if network.genesis_hash == first:
                return network
    return MAINNET


class HeaderChainError(ValueError):
    """A file that is not a chain of headers: the wrong length, a broken link, a header without
    its proof of work, or a target the difficulty rule does not allow."""


@dataclass(frozen=True)
class Header:
    version: int
    previous_hash: str          # the block before, as explorers spell a block hash (hex, most significant byte first)
    merkle_root: bytes          # the 32 bytes as the header carries them (the order a timestamp proof's final digest uses)
    time: int                   # the block's own time, seconds since 1970 (approximately honest: paper S8)
    bits: int                   # the difficulty target in compact form
    nonce: int


def parse_header(header: bytes) -> Header:
    if len(header) != HEADER_BYTES:
        raise HeaderChainError(f"a block header is {HEADER_BYTES} bytes, not {len(header)}")
    version, previous, merkle_root, time, bits, nonce = struct.unpack("<i32s32sIII", header)
    return Header(version, previous[::-1].hex(), merkle_root, time, bits, nonce)


def raw_hash(header: bytes) -> bytes:
    """SHA-256 twice, in the order the chain carries it (the order the next header's previous-hash field uses)."""
    return hashlib.sha256(hashlib.sha256(header).digest()).digest()


def block_hash(header: bytes) -> str:
    """The block's hash as explorers and the receipt's pulse spell it: the bytes reversed, as hex."""
    return raw_hash(header)[::-1].hex()


def target_from_bits(bits: int) -> int:
    """The target the compact form states; 0 for a form no valid header carries (a negative one)."""
    if bits & 0x00800000:
        return 0
    size, word = bits >> 24, bits & 0x007FFFFF
    return word >> (8 * (3 - size)) if size <= 3 else word << (8 * (size - 3))


def bits_from_target(target: int) -> int:
    """The compact form of a target, as the chain's rule encodes it (the top three bytes, shifted
    down one when their high bit would read as a sign)."""
    size = (target.bit_length() + 7) // 8
    mantissa = target << (8 * (3 - size)) if size <= 3 else target >> (8 * (size - 3))
    if mantissa & 0x00800000:
        mantissa >>= 8
        size += 1
    return mantissa | (size << 24)


def meets_target(header: bytes, network: Network = MAINNET) -> bool:
    """The proof of work: the header's hash, read as a number, is at most the target its bits state,
    and that target is one the network's rules allow."""
    target = target_from_bits(parse_header(header).bits)
    return 0 < target <= network.max_target and int.from_bytes(raw_hash(header), "little") <= target


def retarget_bits(last_bits: int, first_time: int, last_time: int, network: Network = MAINNET) -> int:
    """The target of a new period from the one before: the last target scaled by the time the
    last period took (measured from its first block's time to its last's, held between a quarter
    and four times the two weeks), capped at the network's easiest target."""
    span = last_time - first_time
    span = max(TARGET_TIMESPAN_SECONDS // 4, min(span, TARGET_TIMESPAN_SECONDS * 4))
    target = target_from_bits(last_bits) * span // TARGET_TIMESPAN_SECONDS
    return bits_from_target(min(target, network.max_target))


def expected_bits(height: int, read_header: Callable[[int], bytes | None], network: Network | None = None) -> int | None:
    """What the difficulty rule requires of the header at `height`, read off the headers before it:
    the network's easiest target at height 0; inside a period, the previous header's; at a period's
    start, the retarget from the last period's first and last times. None when a header the rule
    needs is not in hand (a chain that does not start at height 0). The network is the first
    block's when not given."""
    if network is None:
        network = network_of(read_header(0))
    if height == 0:
        return network.max_bits
    previous = read_header(height - 1)
    if previous is None:
        return None
    last = parse_header(previous)
    if height % RETARGET_INTERVAL != 0:
        return last.bits
    first = read_header(height - RETARGET_INTERVAL)
    if first is None:
        return None
    return retarget_bits(last.bits, parse_header(first).time, last.time, network)


def check_link(height: int, header: bytes, previous: bytes | None, read_header: Callable[[int], bytes | None],
               network: Network | None = None) -> None:
    """One header against the chain before it: the link to its predecessor (when in hand), the
    difficulty rule (when the headers it needs are in hand), and its own proof of work under the
    network's limit (the first block's network when not given). Raises HeaderChainError naming the
    height and what failed."""
    if network is None:
        network = network_of(header if height == 0 else read_header(0))
    parsed = parse_header(header)
    if previous is not None and parsed.previous_hash != block_hash(previous):
        raise HeaderChainError(f"the header at height {height} names {parsed.previous_hash[:16]}… as the block before it, "
                               f"but the header at height {height - 1} hashes to {block_hash(previous)[:16]}…")
    required = expected_bits(height, read_header, network)
    if required is not None and parsed.bits != required:
        raise HeaderChainError(f"the header at height {height} states the target {parsed.bits:#010x}; the difficulty rule "
                               f"requires {required:#010x} there")
    if not meets_target(header, network):
        raise HeaderChainError(f"the header at height {height} does not meet its own target ({parsed.bits:#010x}): no proof of work")


@dataclass(frozen=True)
class ChainCheck:
    """What one walk over a chain file established."""
    first_height: int
    tip_height: int
    tip_hash: str
    pin_height: int | None              # where the pinned block hash sits in the chain, or None when it is not there
    periods_unchecked: int              # period starts whose retarget could not be checked (a chain not starting at height 0)
    network: str = MAINNET.name         # the chain's network by its first block: mainnet, or signet for a trial


class HeaderChain:
    """A chain file in memory: 80-byte records in height order, the first at `first_height`."""

    def __init__(self, data: bytes, first_height: int = 0):
        if not data:
            raise HeaderChainError("the chain file is empty")
        if len(data) % HEADER_BYTES != 0:
            raise HeaderChainError(f"the chain file's length ({len(data)} bytes) is not a whole number of {HEADER_BYTES}-byte headers")
        if first_height < 0:
            raise HeaderChainError("the first height cannot be negative")
        self.data = data
        self.first_height = first_height

    @classmethod
    def from_file(cls, path: Path, first_height: int = 0) -> "HeaderChain":
        return cls(Path(path).read_bytes(), first_height)

    @property
    def length(self) -> int:
        return len(self.data) // HEADER_BYTES

    @property
    def tip_height(self) -> int:
        return self.first_height + self.length - 1

    def has(self, height: int) -> bool:
        return self.first_height <= height <= self.tip_height

    def header(self, height: int) -> bytes:
        if not self.has(height):
            raise KeyError(height)
        offset = (height - self.first_height) * HEADER_BYTES
        return self.data[offset:offset + HEADER_BYTES]

    def header_or_none(self, height: int) -> bytes | None:
        return self.header(height) if self.has(height) else None

    def block_hash(self, height: int) -> str:
        return block_hash(self.header(height))

    def merkle_root(self, height: int) -> bytes:
        return parse_header(self.header(height)).merkle_root

    def block_time(self, height: int) -> int:
        return parse_header(self.header(height)).time

    def bits(self, height: int) -> int:
        return parse_header(self.header(height)).bits

    def check(self, pin_block: str | None = None) -> ChainCheck:
        """One walk over every header: continuity, the difficulty rule and the proof of work, and
        where the pinned block hash sits. Raises HeaderChainError at the first header that fails."""
        pin_raw = bytes.fromhex(pin_block)[::-1] if pin_block is not None else None
        network = self.network
        pin_height = None
        unchecked = 0
        previous: bytes | None = None
        previous_hash: bytes | None = None
        for index in range(self.length):
            height = self.first_height + index
            header = self.data[index * HEADER_BYTES:(index + 1) * HEADER_BYTES]
            parsed = parse_header(header)
            if previous_hash is not None and header[4:36] != previous_hash:
                raise HeaderChainError(f"the header at height {height} names {parsed.previous_hash[:16]}… as the block before it, "
                                       f"but the header at height {height - 1} hashes to {previous_hash[::-1].hex()[:16]}…")
            required = self._required_bits(height, parsed, previous, network)
            if required is None:
                unchecked += 1
            elif parsed.bits != required:
                raise HeaderChainError(f"the header at height {height} states the target {parsed.bits:#010x}; the difficulty rule "
                                       f"requires {required:#010x} there")
            digest = raw_hash(header)
            target = target_from_bits(parsed.bits)
            if not (0 < target <= network.max_target and int.from_bytes(digest, "little") <= target):
                raise HeaderChainError(f"the header at height {height} does not meet its own target ({parsed.bits:#010x}): no proof of work")
            if pin_raw is not None and digest == pin_raw:
                pin_height = height
            previous, previous_hash = header, digest
        return ChainCheck(self.first_height, self.tip_height, previous_hash[::-1].hex(), pin_height, unchecked, network.name)

    @property
    def network(self) -> Network:
        """The chain's network by its first block (Bitcoin's for a chain starting later)."""
        return network_of(self.header_or_none(0))

    def _required_bits(self, height: int, parsed: Header, previous: bytes | None, network: Network) -> int | None:
        """The difficulty rule for one header during the walk, with the previous header already in
        hand; None when the rule needs a header before the chain's first."""
        if height == 0:
            return network.max_bits
        if previous is None:
            return None
        if height % RETARGET_INTERVAL != 0:
            return parse_header(previous).bits
        first = self.header_or_none(height - RETARGET_INTERVAL)
        if first is None:
            return None
        last = parse_header(previous)
        return retarget_bits(last.bits, parse_header(first).time, last.time, network)
