"""The one-way chain beside the seed key (paper S7.2, the seed's second part; DRAFT, December 2026).

Whenever the signing service makes a seed key, it draws a random 32-byte last link chi_L, L = 2^20,
and hashes backward, chi_(l-1) = H("certified-seed-chain-v1|" || chi_l) (rulebook.seeds). The anchor
chi_0 goes into the key-log entry beside the public seed key, where the root signs it; the l-th
receipt issued under the key carries (l, chi_l), each link once, in order; a key whose chain is used
up is rotated. The service keeps the last link in the keys folder, owner-only, and derives the whole
chain into memory when it loads the keys (about half a second and 32 MB for L = 2^20); a counter
file beside it, written durably before a link is handed out, says which link is next, so that a
crash can skip a link but never hand one out twice. The counter is taken on trust only after the
service has checked it against the receipts already issued under the key (service.py
_reconcile_chain_counter): a keys folder restored from an older copy would otherwise hand a link
out twice, and nothing in a reader's check would notice (7 December 2026).
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from rulebook import constants
from rulebook.seeds import LINK_LENGTH, chain_values

from .storage import write_durably

CHAIN_FILE = "seed.chain.key"          # {"length": L, "last_link": chi_L in hex}: a secret, owner-only, never overwritten
COUNTER_FILE = "seed.chain.next"       # the index of the next link to hand out, as decimal text


LOW_WATER = 10_000                     # the pass warns when this many links, or a tenth of a short chain, are left


def low_water(length: int) -> int:
    return min(LOW_WATER, max(1, length // 10))


class ChainExhausted(Exception):
    """Every link of the chain has been handed out: the key must be rotated before another receipt."""


class SeedChain:
    """A seed key's chain, with the counter that hands its links out in order."""

    def __init__(self, last_link: bytes, length: int, *, folder: Path | None = None, next_index: int | None = 1):
        """next_index None: the counter file was missing, and the service sets the index from the
        receipts it finds before any link leaves."""
        if next_index is not None and not 1 <= next_index <= length + 1:
            raise ValueError("the next index is 1 to L + 1")
        self.last_link, self.length = bytes(last_link), int(length)
        self.values = chain_values(self.last_link, self.length)
        self.folder, self.next_index = folder, next_index
        self._lock = threading.Lock()

    @classmethod
    def generate(cls, length: int = constants.SEED_CHAIN_LENGTH) -> "SeedChain":
        return cls(os.urandom(LINK_LENGTH), length)

    @property
    def anchor(self) -> bytes:
        """chi_0, the value the key-log entry carries."""
        return self.values[:LINK_LENGTH]

    @property
    def anchor_hex(self) -> str:
        return self.anchor.hex()

    def link(self, index: int) -> bytes:
        """chi_index, 1 <= index <= L."""
        if not 1 <= index <= self.length:
            raise ValueError(f"a link index is 1 to {self.length}")
        return self.values[LINK_LENGTH * index:LINK_LENGTH * (index + 1)]

    @property
    def remaining(self) -> int | None:
        return None if self.next_index is None else self.length - self.next_index + 1

    def set_next_index(self, index: int) -> None:
        """Set the counter, written durably: the service's reconciliation with the receipts issued."""
        if not 1 <= index <= self.length + 1:
            raise ValueError("the next index is 1 to L + 1")
        with self._lock:
            if self.folder is None:
                raise RuntimeError("the chain is not saved yet, so its counter has nowhere to live")
            write_durably(self.folder / COUNTER_FILE, f"{index}\n".encode("ascii"), 0o600)
            self.next_index = index

    def next_link(self) -> tuple[int, bytes]:
        """The next unused link and its index, the counter written durably before the link leaves."""
        with self._lock:
            if self.folder is None:
                raise RuntimeError("the chain is not saved yet, so its counter has nowhere to live")
            if self.next_index is None:
                raise RuntimeError("the chain's counter is not known yet: the service sets it from the receipts issued before any link leaves")
            if self.next_index > self.length:
                raise ChainExhausted(f"all {self.length} links of the chain have been used")
            index = self.next_index
            write_durably(self.folder / COUNTER_FILE, f"{index + 1}\n".encode("ascii"), 0o600)
            self.next_index = index + 1
            return index, self.link(index)

    def secret_json(self) -> bytes:
        """What the keys folder keeps: the length and the last link, from which the chain derives."""
        return json.dumps({"length": self.length, "last_link": self.last_link.hex()}).encode("ascii")
