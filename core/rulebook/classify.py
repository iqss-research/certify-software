"""Sorting files by the schema's lists (paper 2.1, 3.3.1, 4.2; constants.json).

Code is recognized by the extension list, matched as bytes with case mattering; an output's
kind by the kind map; and the runtime-cache paths are the ones a recorded run must never name.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from . import constants


def is_code(path: str) -> bool:
    return any(path.endswith(ext) for ext in constants.CODE_EXTENSIONS)


def kind_of(path: str) -> str:
    """The output kind of a file by the schema's kind map; "other" when no extension matches."""
    for kind, extensions in constants.KIND_MAP.items():
        if any(path.endswith(ext) for ext in extensions):
            return kind
    return constants.KIND_OTHER


def inventory(paths: Iterable[str]) -> dict[str, int]:
    """Counts of files by kind, the certificate's output inventory (paper 3.3.1)."""
    counts: dict[str, int] = {}
    for path in paths:
        kind = kind_of(path)
        counts[kind] = counts.get(kind, 0) + 1
    return counts


@dataclass
class Partition:
    """The deposited files split into the paper's groups (2.1). `data` and `inputs` are None
    when the split is unknown: it needs the dependency audit's list of the files the scripts read."""
    code: dict[str, bytes]
    data: dict[str, bytes] | None
    inputs: dict[str, bytes] | None
    environment: dict[str, bytes]


def partition(files: Mapping[str, bytes], data_paths: Iterable[str] | None) -> Partition:
    """Code by the extension list, except under the library root (paper S2.1; constants.json
    library_root: group u whatever the extension); the environment group is the capsule file alone;
    data is what the audit says the scripts read, outside the library root; other inputs are the rest.
    A packed folder (rulebook.packed) is one entry, its path with a trailing slash carrying pack(U),
    and belongs whole to the data group when the audit found a read of it or of any path under it."""
    from .packed import with_entries                     # the packed-folder rules read the list inside P*
    entries = with_entries(files)
    code = {p: b for p, b in entries.items() if is_code(p) and not under_library_root(p)}
    environment = {p: b for p, b in entries.items() if p == constants.CAPSULE_PATH}
    rest = {p: b for p, b in entries.items() if p not in code and p not in environment}
    if data_paths is None:
        return Partition(code, None, None, environment)
    wanted = {p for p in data_paths if not under_library_root(p)}
    data = {p: b for p, b in rest.items() if p in wanted or (p.endswith("/") and any(w == p[:-1] or w.startswith(p) for w in wanted))}
    return Partition(code, data, {p: b for p, b in rest.items() if p not in data}, environment)


def under_library_root(path: str) -> bool:
    """Whether a path lies under the vendored library root, whose files are other inputs whatever
    their extension, never targets, and exempt from the read patterns."""
    return path.startswith(constants.LIBRARY_ROOT)


def is_runtime_cache(path: str) -> bool:
    """Whether a path is on the schema's runtime-cache list: a named folder anywhere in the path,
    a named file at any depth, or a file with a listed extension."""
    for pattern in constants.RUNTIME_CACHE_PATHS:
        if pattern.startswith("*"):
            if path.endswith(pattern[1:]):
                return True
        elif pattern.endswith("/"):
            if ("/" + pattern) in ("/" + path):
                return True
        elif path == pattern or path.endswith("/" + pattern):
            return True
    return False
