"""The public random value beta (paper 3.1): the newest Bitcoin block six confirmations deep, read
when a deposit arrives. A date floor, not a source of randomness. An unreachable source is a
refusal (v), never a deposit with the field left empty.

Two sources: a stand-in for the tests, and a reader of an Esplora-style block explorer over
HTTPS (blockstream.info by default; mempool.space speaks the same interface). Which public
source the live service uses is a recorded decision, not a rule. The tip's height is always
the explorer's; the block's hash and time come from the stored header chain when it reaches
that height (headers.py), from the explorer otherwise.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol

from rulebook import constants
from rulebook.coherence import is_deep_enough
from rulebook.hashing import is_hex64

if TYPE_CHECKING:
    from .headers import HeaderStore


class PulseUnavailable(Exception):
    """The public source of the pulse could not be read."""


@dataclass(frozen=True)
class PulseReading:
    height: int
    block_hash: str
    block_time: int                        # the block's own time, an assertion of the chain, kept for the gate
    tip_height: int                        # the chain's tip when the pulse was read

    def as_pulse(self) -> dict[str, Any]:
        """The three fields the receipt records (constants.json pulse_source.record)."""
        return {"source": constants.PULSE_SOURCE, "height": self.height, "block_hash": self.block_hash}


class PulseSource(Protocol):
    def read(self) -> PulseReading: ...


class StandInPulse:
    """A pulse source the tests control."""

    def __init__(self, reading: PulseReading | None = None):
        self.reading = reading
        self.available = reading is not None

    def read(self) -> PulseReading:
        if not self.available or self.reading is None:
            raise PulseUnavailable("the stand-in pulse source is switched off")
        return self.reading


class EsploraPulse:
    """Reads the newest block six confirmations deep from an Esplora-style API."""

    def __init__(self, base_url: str = "https://blockstream.info/api", timeout: float = 15.0, headers: "HeaderStore | None" = None):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.headers = headers

    def read(self) -> PulseReading:
        tip = int(self._get_text("/blocks/tip/height"))
        height = tip - (constants.MIN_CONFIRMATIONS - 1)
        if self.headers is not None and self.headers.has(height):
            reading = PulseReading(height, self.headers.block_hash(height), self.headers.block_time(height), tip)
        else:
            block_hash = self._get_text(f"/block-height/{height}").strip()
            if not is_hex64(block_hash):
                raise PulseUnavailable(f"the block hash at height {height} is not 64 hexadecimal characters")
            block = self._get_json(f"/block/{block_hash}")
            reading = PulseReading(height, block_hash, int(block["timestamp"]), tip)
        if not is_deep_enough(reading.height, reading.tip_height):
            raise PulseUnavailable("the block read is not six confirmations deep")
        return reading

    def _get_text(self, path: str) -> str:
        try:
            with urllib.request.urlopen(self.base_url + path, timeout=self.timeout) as response:
                return response.read().decode("utf-8")
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise PulseUnavailable(f"cannot read {self.base_url + path}: {exc}") from exc

    def _get_json(self, path: str) -> dict[str, Any]:
        try:
            return json.loads(self._get_text(path))
        except json.JSONDecodeError as exc:
            raise PulseUnavailable(f"{self.base_url + path} did not return JSON") from exc
