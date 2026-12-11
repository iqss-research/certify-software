"""The stored chain of Bitcoin block headers (paper S8, "How the evidence ages"): fetched from the
block explorer the archive already reads, checked header by header with the rule book's rules
(continuity, the difficulty rule, the proof of work), kept up to date by a timer, read by the
archive itself in place of the explorer, and served to readers, so that the check of every
certificate's dates runs with no network. The whole chain is 80 bytes a block, under a hundred
megabytes, stored once for all certificates.

    <state>/headers/headers.bin    the headers as 80-byte records in height order from height 0
    <state>/headers/headers.json   the tip's height and hash, and when the chain last grew

The explorer is asked ten blocks at a time (an Esplora-style `GET /blocks/<height>` answers the ten
blocks ending there, with every header field), each header is rebuilt from the fields and must
hash to the id the explorer gave, and only blocks six confirmations deep are stored, as the
pulse reads them. A fetch is resumable: it continues from the stored tip, pauses on errors and
stops after repeated ones, and the next run carries on. A full fetch is about a hundred thousand
requests, made one at a time with a pause between them; a public explorer that throttles
(blockstream.info answered 429 after some seven hundred requests in three minutes on 10 December
2026, and kept refusing for minutes) is better replaced for the one-time fetch by another
server of the same interface (`archive-service headers fetch --explorer`).
"""

from __future__ import annotations

import json
import os
import struct
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rulebook import constants
from rulebook.headers import HEADER_BYTES, HeaderChainError, block_hash, check_link, parse_header

from .storage import write_durably

CHAIN_FILE = "headers.bin"
NOTE_FILE = "headers.json"
BLOCKS_PER_REQUEST = 10                 # what the explorer answers per request
RANGE_CEILING = 50_000                  # the most headers one range read answers (4 MB); the whole file is its own read
HEADERS_PER_ROUND = 5_000               # what one timer round fetches at most (500 requests), so a round stays short
REORG_SEARCH_LIMIT = 1_000              # how far back a stored tail may be re-fetched when the explorer disagrees with it
RETRY_PAUSES_SECONDS = (5, 10, 20, 40, 60)   # the pauses after consecutive errors; after the last, the fetch stops for this run
PAUSE_SECONDS = 0.2                     # between requests: a few a second, gentle on a public explorer


class ExplorerUnavailable(Exception):
    """The explorer could not be reached, or answered something that is not a block."""


class HeadersError(Exception):
    """The stored chain and the explorer disagree too deeply to be reconciled on their own."""


class HeaderStore:
    """The chain file under the state folder, read by height and extended only by verified headers."""

    def __init__(self, folder: Path):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.file = self.folder / CHAIN_FILE
        self.note = self.folder / NOTE_FILE
        self._lock = threading.Lock()
        self._trim_partial_record()

    # ---- reads -----------------------------------------------------------------------------------

    @property
    def count(self) -> int:
        return self.file.stat().st_size // HEADER_BYTES if self.file.exists() else 0

    @property
    def tip_height(self) -> int | None:
        count = self.count
        return count - 1 if count else None

    @property
    def tip_hash(self) -> str | None:
        tip = self.tip_height
        return self.block_hash(tip) if tip is not None else None

    def has(self, height: int) -> bool:
        return 0 <= height < self.count

    def header(self, height: int) -> bytes:
        if not self.has(height):
            raise KeyError(height)
        with self.file.open("rb") as handle:
            handle.seek(height * HEADER_BYTES)
            return handle.read(HEADER_BYTES)

    def header_or_none(self, height: int) -> bytes | None:
        return self.header(height) if self.has(height) else None

    def block_hash(self, height: int) -> str:
        return block_hash(self.header(height))

    def block_time(self, height: int) -> int:
        return parse_header(self.header(height)).time

    def merkle_root(self, height: int) -> bytes:
        return parse_header(self.header(height)).merkle_root

    def range_bytes(self, first: int, last: int) -> bytes:
        """The headers from height `first` to `last` inclusive, clipped at the tip; ValueError for a
        range that is backwards, negative, or wider than the ceiling."""
        if first < 0 or last < first:
            raise ValueError("a range of headers is from a height to a later one, both at or above 0")
        if last - first + 1 > RANGE_CEILING:
            raise ValueError(f"a range read answers at most {RANGE_CEILING} headers; fetch the whole file instead")
        count = self.count
        if first >= count:
            return b""
        with self.file.open("rb") as handle:
            handle.seek(first * HEADER_BYTES)
            return handle.read((min(last, count - 1) - first + 1) * HEADER_BYTES)

    def status(self) -> dict[str, Any]:
        """The line /health carries: the tip's height and hash, and when the chain last grew."""
        updated = None
        if self.note.is_file():
            try:
                updated = json.loads(self.note.read_text()).get("updated_unix")
            except (OSError, ValueError):
                updated = None
        return {"tip_height": self.tip_height, "tip_hash": self.tip_hash, "updated_unix": updated}

    # ---- writes ------------------------------------------------------------------------------------

    def append(self, headers: Sequence[bytes], now: int | None = None) -> int:
        """Extend the chain by headers for the heights after the tip, in order, each checked against
        the chain before it (rulebook.headers.check_link) before any is written; the file is
        extended in one write and flushed, then the note is rewritten. Returns the new count."""
        with self._lock:
            start = self.count
            pending: dict[int, bytes] = {}

            def read_header(height: int) -> bytes | None:
                return pending.get(height) if height >= start else self.header_or_none(height)

            previous = self.header_or_none(start - 1)
            for offset, header in enumerate(headers):
                height = start + offset
                check_link(height, header, previous, read_header)
                pending[height] = header
                previous = header
            if not pending:
                return start
            with self.file.open("ab") as handle:
                handle.write(b"".join(pending[h] for h in sorted(pending)))
                handle.flush()
                os.fsync(handle.fileno())
            self._write_note(now)
            return start + len(pending)

    def truncate(self, count: int, now: int | None = None) -> None:
        """Keep the first `count` headers (after a disagreement with the explorer about the tail)."""
        with self._lock:
            if count < 0 or count > self.count:
                raise ValueError(f"the chain holds {self.count} headers; cannot keep {count}")
            if self.file.exists():
                os.truncate(self.file, count * HEADER_BYTES)
            self._write_note(now)

    def _write_note(self, now: int | None) -> None:
        note = {"tip_height": self.tip_height, "tip_hash": self.tip_hash, "updated_unix": int(time.time()) if now is None else now}
        write_durably(self.note, json.dumps(note, indent=1).encode("utf-8"))

    def _trim_partial_record(self) -> None:
        """A crash mid-write can leave a partial last record; the file is the truth, whole records only."""
        if self.file.exists():
            size = self.file.stat().st_size
            if size % HEADER_BYTES:
                os.truncate(self.file, size - size % HEADER_BYTES)


class Esplora:
    """The block explorer as the fetch reads it (blockstream.info by default; mempool.space speaks
    the same interface): the tip's height, ten blocks at a time, or one header by height."""

    def __init__(self, base_url: str = "https://blockstream.info/api", timeout: float = 15.0, pause_seconds: float = PAUSE_SECONDS,
                 sleep: Callable[[float], None] = time.sleep):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.pause_seconds = pause_seconds
        self.sleep = sleep

    def tip_height(self) -> int:
        try:
            return int(self._get("/blocks/tip/height").decode("utf-8").strip())
        except ValueError as exc:
            raise ExplorerUnavailable(f"{self.base_url}: the tip height is not a number") from exc

    def headers_ending_at(self, height: int) -> list[tuple[int, bytes]]:
        """The ten blocks ending at `height` (fewer near the start of the chain) as (height, header)
        pairs in ascending order, each header rebuilt from the explorer's fields and checked to hash
        to the id the explorer gave."""
        try:
            blocks = json.loads(self._get(f"/blocks/{height}").decode("utf-8"))
            pairs = sorted((int(block["height"]), _header_from_fields(block)) for block in blocks)
        except (ValueError, KeyError, TypeError) as exc:
            raise ExplorerUnavailable(f"{self.base_url}/blocks/{height} did not describe blocks: {exc}") from exc
        return pairs

    def block_hash(self, height: int) -> str:
        return self._get(f"/block-height/{height}").decode("utf-8").strip()

    def header_at(self, height: int) -> bytes:
        """One header by height through two requests, for a block a ten-block answer did not cover."""
        block_id = self.block_hash(height)
        try:
            header = bytes.fromhex(self._get(f"/block/{block_id}/header").decode("utf-8").strip())
        except ValueError as exc:
            raise ExplorerUnavailable(f"{self.base_url}: the header of block {height} is not hex") from exc
        if len(header) != HEADER_BYTES or block_hash(header) != block_id:
            raise ExplorerUnavailable(f"{self.base_url}: the header served for block {height} does not hash to its id")
        return header

    def _get(self, path: str, missing_ok: bool = False) -> bytes | None:
        """One read; with `missing_ok`, an answer of 404 (a transaction the explorer does not know)
        is None instead of an error."""
        request = urllib.request.Request(self.base_url + path, headers={"User-Agent": "archive-service"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return response.read()
        except urllib.error.HTTPError as exc:
            if missing_ok and exc.code == 404:
                return None
            raise ExplorerUnavailable(f"cannot read {self.base_url + path}: {exc}") from exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise ExplorerUnavailable(f"cannot read {self.base_url + path}: {exc}") from exc
        finally:
            if self.pause_seconds > 0:
                self.sleep(self.pause_seconds)


def _header_from_fields(block: dict[str, Any]) -> bytes:
    """The 80 bytes from an explorer's block description; a mismatch with the id is the explorer's error."""
    previous = bytes.fromhex(block.get("previousblockhash") or "00" * 32)[::-1]
    merkle_root = bytes.fromhex(block["merkle_root"])[::-1]
    header = struct.pack("<i32s32sIII", int(block["version"]), previous, merkle_root, int(block["timestamp"]), int(block["bits"]), int(block["nonce"]))
    if block_hash(header) != block["id"]:
        raise ValueError(f"the fields of block {block.get('height')} do not hash to its id")
    return header


@dataclass
class FetchSummary:
    """What one fetch did: the headers added, where the chain stands, the explorer's tip, the
    requests made, and why it stopped before catching up (None when it caught up or reached its limit)."""
    added: int = 0
    tip_height: int | None = None
    explorer_tip: int | None = None
    requests: int = 0
    stopped: str | None = None

    def to_mapping(self) -> dict[str, Any]:
        return {"added": self.added, "tip_height": self.tip_height, "explorer_tip": self.explorer_tip, "requests": self.requests, "stopped": self.stopped}


def fetch(store: HeaderStore, explorer: Esplora, *, limit: int | None = None, sleep: Callable[[float], None] = time.sleep,
          log: Callable[[str], None] | None = None, now: int | None = None) -> FetchSummary:
    """Extend the stored chain towards the explorer's tip less five blocks (six confirmations):
    ten headers a request, each batch verified and appended before the next is asked for. Errors
    pause the fetch (5, 10, 20, 40, 60 seconds) and after five in a row it stops for this run; a
    stored tail the explorer no longer agrees with is re-fetched from the last block both agree on.
    `limit` caps the headers added in this run."""
    summary = FetchSummary(tip_height=store.tip_height)
    failures = 0
    while True:
        try:
            if summary.explorer_tip is None:
                summary.explorer_tip = explorer.tip_height()
                summary.requests += 1
            target = summary.explorer_tip - (constants.MIN_CONFIRMATIONS - 1)
            start = store.count
            if start > target or (limit is not None and summary.added >= limit):
                break
            end = min(start + BLOCKS_PER_REQUEST - 1, target)
            if limit is not None:
                end = min(end, start + limit - summary.added - 1)
            batch = [header for height, header in explorer.headers_ending_at(end) if start <= height <= end]
            summary.requests += 1
            if len(batch) != end - start + 1:
                batch = [explorer.header_at(height) for height in range(start, end + 1)]
                summary.requests += 2 * len(batch)
            try:
                store.append(batch, now)
            except HeaderChainError as exc:
                kept = _reconcile(store, explorer, summary, now)
                if log:
                    log(f"the explorer disagreed with the stored tail ({exc}); kept {kept} header(s) and continuing from there")
                continue
            summary.added += len(batch)
            summary.tip_height = store.tip_height
            failures = 0
            if log and (end + 1) % 10_000 == 0:
                log(f"{end + 1} headers stored (explorer tip {summary.explorer_tip})")
        except ExplorerUnavailable as exc:
            if failures >= len(RETRY_PAUSES_SECONDS):
                summary.stopped = f"the explorer failed {failures} times in a row; last: {exc}"
                break
            pause = RETRY_PAUSES_SECONDS[failures]
            failures += 1
            if log:
                log(f"explorer error ({exc}); pausing {pause} s")
            sleep(pause)
        except HeadersError as exc:
            summary.stopped = str(exc)
            break
    summary.tip_height = store.tip_height
    return summary


def _reconcile(store: HeaderStore, explorer: Esplora, summary: FetchSummary, now: int | None) -> int:
    """The explorer's next header does not continue the stored chain: walk back over the stored tail
    until a stored block's hash is the one the explorer names at that height, keep the chain to
    there, and let the fetch continue. More than REORG_SEARCH_LIMIT blocks of disagreement is
    beyond a reorganization six confirmations allow, and the operator is told."""
    count = store.count
    for height in range(count - 1, max(-1, count - 1 - REORG_SEARCH_LIMIT), -1):
        summary.requests += 1
        if explorer.block_hash(height) == store.block_hash(height):
            store.truncate(height + 1, now)
            return height + 1
    raise HeadersError(f"the explorer disagrees with the stored chain for more than {REORG_SEARCH_LIMIT} blocks below height {count}; "
                       "the stored chain or the explorer is not the public chain, and the operator has to decide which")
