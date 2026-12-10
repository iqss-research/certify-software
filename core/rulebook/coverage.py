"""Re-execution coverage (paper S3.2): n_c, the number of steps a reader could re-run from stored
starting files, out of n. One rule for the author's program, which writes the pair into the
certificate, and the checker, which recomputes it.

A step is replayable when every file of its pre-state is in hand as bytes, except a held file
(confidential data outside the archive's custody, paper S3.5) that neither the step's script nor
anything it calls reads: such a file sits in the pre-state of every step but concerns only the
steps that read it, and those are outside coverage.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Protocol

from .audit import AuditResult
from .spellings import CURRENT, Spellings
from .hashing import file_digest

InHand = Callable[[str, str], bool]     # (path, digest) -> whether the bytes are available


class BlobReader(Protocol):
    def has(self, digest: str) -> bool: ...
    def read(self, digest: str) -> bytes: ...


@dataclass(frozen=True)
class ByteSources:
    """Where a manifest entry's bytes may be found (paper S3.2, S4.2): the stored blobs; P*, for a
    file unchanged since deposit; and files the reader supplied, fetched dependencies and held
    files, each accepted only when it hashes to the entry. A held file's entry carries its declared
    hash under the held salt (pinned), its bytes having been checked against that declaration."""
    blobs: BlobReader
    package_files: Mapping[str, bytes] | None = None
    salt: bytes | None = None
    supplied: Mapping[str, bytes] = field(default_factory=dict)
    pinned: Mapping[str, str] = field(default_factory=dict)

    def in_hand(self, path: str, digest: str) -> bool:
        return self.blobs.has(digest) or any(self._matches(path, data, digest) for data in self._candidates(path))

    def bytes_of(self, path: str, digest: str) -> bytes | None:
        if self.blobs.has(digest):
            return self.blobs.read(digest)
        return next((data for data in self._candidates(path) if self._matches(path, data, digest)), None)

    def _candidates(self, path: str) -> Iterable[bytes]:
        from .packed import packed_bytes                    # a packed folder's entry is rebuilt from P* (paper S4.2)
        for files in (self.supplied, self.package_files or {}):
            if path in files:
                yield files[path]
            elif path.endswith("/") and any(p.startswith(path) for p in files):
                yield packed_bytes(files, path)

    def _matches(self, path: str, data: bytes, digest: str) -> bool:
        if path in self.pinned:
            return self.pinned[path] == digest
        return file_digest(path, data, self.salt) == digest


def bytes_in_hand(blobs: BlobReader, package_files: Mapping[str, bytes] | None, salt: bytes | None) -> InHand:
    """The in-hand rule over the blobs and P* alone (finding 2's coverage)."""
    return ByteSources(blobs, package_files, salt).in_hand


def replayable_indices(pre_states: Iterable[Mapping[str, str]], scripts: Iterable[str], in_hand: InHand,
                       held: Collection[str] = (), audit: AuditResult | None = None, spellings: Spellings = CURRENT) -> list[int]:
    """The indices of the replayable steps, over the steps' pre-state manifests, each paired with
    the step's script: what the re-execution check draws from."""
    indices = []
    for index, (manifest, script) in enumerate(zip(pre_states, scripts)):
        unread = unread_held_paths(script, held, audit, spellings)
        if all(in_hand(path, digest) for path, digest in manifest.items() if path not in unread):
            indices.append(index)
    return indices


def unread_held_paths(script: str, held: Collection[str], audit: AuditResult | None, spellings: Spellings = CURRENT) -> set[str]:
    """The held files a step's script, and what it calls, does not read: a step is replayable
    without them, and the rebuild leaves them out when they are not in hand (paper S3.5)."""
    touched = dependency_reads_reachable_from(audit, script) if audit is not None and held else set()
    return {path for path in held if not _touches(path, touched, spellings)}


def _touches(held_path: str, touched: set[str], spellings: Spellings = CURRENT) -> bool:
    """Whether a step's reads reach a held entry: the file itself, or, for a held folder, the folder named
    with or without its trailing slash or anything under it (2026-10-20: a folder named in a variable and
    listed with os.listdir was read as unread, and the step ran without it and failed). Under the
    spellings before that change, the entry as spelled alone."""
    if not spellings.has("held-folder-read"):
        return held_path in touched
    folder = held_path.rstrip("/")
    return held_path in touched or folder in touched or any(t.startswith(folder + "/") for t in touched)


def replayable_steps(pre_states: Iterable[Mapping[str, str]], scripts: Iterable[str], in_hand: InHand,
                     held: Collection[str] = (), audit: AuditResult | None = None, spellings: Spellings = CURRENT) -> int:
    """n_c: how many steps are replayable."""
    return len(replayable_indices(pre_states, scripts, in_hand, held, audit, spellings))


def dependency_reads_reachable_from(audit: AuditResult, script: str) -> set[str]:
    """The paths under the dependency root that a script, or any script it calls (transitively), reads."""
    edges: dict[str, set[str]] = {}
    for caller, called in audit.invoked:
        edges.setdefault(caller, set()).add(called)
    seen, frontier = {script}, [script]
    while frontier:
        current = frontier.pop()
        for called in edges.get(current, ()):
            if called not in seen:
                seen.add(called)
                frontier.append(called)
    return {path for s in seen for path in audit.dependency_reads.get(s, ())}
