"""Work the archive repeats on its own: the later pass and the hourly ledger head, run by whoever hosts the
archive (its own `serve`, or a connector such as certify-dv)."""
from __future__ import annotations

import threading
from collections.abc import Callable


class Repeating:
    """Run `action` every `interval_seconds` in a thread of its own; an interval of zero means never."""

    def __init__(self, name: str, interval_seconds: float, action: Callable[[], object], on_error: Callable[[str, Exception], None]) -> None:
        self.name = name
        self.interval_seconds = interval_seconds
        self.action = action
        self.on_error = on_error
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self.interval_seconds <= 0 or self._thread is not None:
            return
        self._thread = threading.Thread(target=self._loop, daemon=True, name=f"repeating-{self.name}")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(self.interval_seconds):
            try:
                self.action()
            except Exception as exc:  # noqa: BLE001 -- a failed round must not end the timer
                self.on_error(self.name, exc)
