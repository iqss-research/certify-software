"""What the reader supplies for the offline dates check: the stored chain of Bitcoin block
headers and the block hash pinned beside the trust root (paper S8; finding 9).

The chain is read and walked once (continuity, the difficulty rule, the proof of work), the pinned
block is located in it, and every block the findings then read is either confirmed by the pin
(at or before the pinned block) or provisional (after it, or with no pin in the chain), as the
paper has it: beyond the pinned block the difficulty rule proves that work was spent, not that the
headers are the public chain, until a later pin confirms them.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from ..hashing import is_hex64
from ..headers import ChainCheck, HeaderChain, HeaderChainError
from .context import short


@dataclass
class StoredChain:
    chain: HeaderChain
    checked: ChainCheck
    pin_block: str | None

    @classmethod
    def from_file(cls, path: Path, pin_block: str | None) -> "StoredChain":
        """The chain file walked once, with the pin located; HeaderChainError when the file is not
        a chain or the pin is not a block hash."""
        if pin_block is not None and not is_hex64(pin_block):
            raise HeaderChainError("a pinned block hash is 64 hexadecimal characters, as explorers spell it")
        chain = HeaderChain.from_file(path)
        return cls(chain, chain.check(pin_block), pin_block)

    def has(self, height: int) -> bool:
        return self.chain.has(height)

    def block_hash(self, height: int) -> str:
        return self.chain.block_hash(height)

    def merkle_root(self, height: int) -> bytes:
        return self.chain.merkle_root(height)

    def block_time(self, height: int) -> int:
        return self.chain.block_time(height)

    def standing(self, height: int) -> str:
        """Whether the pin confirms a block of the chain, for the part's reason."""
        pin_height = self.checked.pin_height
        if self.pin_block is None:
            return "provisional: no block hash was pinned"
        if pin_height is None:
            return "provisional: the pinned block is not in the stored chain"
        if height <= pin_height:
            return f"confirmed by the pinned block (height {pin_height})"
        return f"provisional: after the pinned block (height {pin_height}), until a later pin confirms it"

    def beyond(self, height: int) -> str:
        return f"the stored chain ends at height {self.checked.tip_height}, before block {height}"

    def notes(self) -> list[str]:
        """The report's lines on the chain and the pin."""
        checked = self.checked
        lines = [f"header chain: {self.chain.length} headers from height {checked.first_height} to {checked.tip_height} "
                 f"(tip {short(checked.tip_hash)}, time {when(self.chain.block_time(checked.tip_height))}); continuity, the difficulty rule "
                 f"and the proof of work hold" + (f"; {checked.periods_unchecked} period start(s) before the chain's first header could not be checked"
                                                if checked.periods_unchecked else "")]
        if checked.network != "mainnet":
            lines.append(f"the chain is the {checked.network} test network's, by its first block: a trial, not the public record")
        if self.pin_block is None:
            lines.append("pinned block: none; every block of the chain is provisional")
        elif checked.pin_height is None:
            lines.append(f"pinned block: {short(self.pin_block)} is not in the stored chain (a chain ending before it, or not the public chain); "
                         "every block of the chain is provisional")
        else:
            lines.append(f"pinned block: {short(self.pin_block)} at height {checked.pin_height}; blocks after it are provisional")
        return lines


def when(unix: int) -> str:
    """A block time in words beside its number."""
    return f"{unix} ({time.strftime('%Y-%m-%d %H:%M', time.gmtime(unix))} UTC)"
