"""The archive's own clock: integer Unix seconds. Its readings are the archive's assertions
(the arrival time in a receipt, the time in a head), never evidence on their own; the tests
use a fixed clock so every time is known."""

from __future__ import annotations

import time
from typing import Protocol


class Clock(Protocol):
    def now(self) -> int: ...


class SystemClock:
    def now(self) -> int:
        return int(time.time())


class FixedClock:
    """A clock the tests move by hand."""

    def __init__(self, start: int):
        self._now = int(start)

    def now(self) -> int:
        return self._now

    def advance(self, seconds: int) -> None:
        self._now += int(seconds)

    def set(self, value: int) -> None:
        self._now = int(value)
