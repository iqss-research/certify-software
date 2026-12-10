"""Packed folders (paper S2.1 "Packed folders", S2.2 preflight, S3.6 refusal ix, S4.1 findings 1 and
2, S9; added to version 1 on 9 October 2026).

A folder of millions of small files is hashed as one entry wherever files are listed with their
hashes, in the group hashes and in every step's manifest: its path followed by one "/", a spelling
no file's path can have, together with H(pack(U)), the folder packed as a tree of its own with
paths starting from U. The author lists the packed folders at preflight in the packed-folder list,
a schema-named file inside P* beside the target list, so that h_u and the receipt bind the choice
before the seed exists. A listed folder must be a folder of P*; may not be, contain, or lie under
the library root or the dependency root; and may contain no code file, no schema-named file and
no other listed folder. The run must not create, change or delete anything under one. The
spelling of the list (one entry per line, the trailing "/" included) and the file's name are ours,
DRAFT, until the schema names them (constants.json packed_folder_list_path).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from . import constants
from .classify import is_code
from .pack import PackError, check_path, pack

PACKED_SUFFIX = "/"
PROPOSAL_MINIMUM_FILES = 10_000           # the proposal is not part of the protocol: folders this large are offered to the author


class PackedListError(ValueError):
    """A packed-folder list that breaks one of the rules of paper S2.1."""


def parse_list(data: bytes) -> list[str]:
    """The entries of a packed-folder list file: one folder per line, each spelled with its trailing slash."""
    entries = [line.strip() for line in data.decode("utf-8", errors="strict").splitlines()]
    return [entry for entry in entries if entry]


def packed_folders(files: Mapping[str, object]) -> list[str]:
    """The packed folders P* declares, checked against its paths; [] when it declares none."""
    raw = files.get(constants.PACKED_FOLDER_LIST_PATH)
    if raw is None:
        return []
    if not isinstance(raw, (bytes, bytearray)):
        raise PackedListError(f"{constants.PACKED_FOLDER_LIST_PATH} is not a file")
    entries = parse_list(bytes(raw))
    check_packed_list(files.keys(), entries)
    return entries


def check_packed_list(paths: Iterable[str], entries: Iterable[str]) -> None:
    """The rules of paper S2.1 for a packed-folder list over these paths; PackedListError names the first broken."""
    paths = list(paths)
    entries = list(entries)
    seen: set[str] = set()
    for entry in entries:
        if not entry.endswith(PACKED_SUFFIX) or entry == PACKED_SUFFIX:
            raise PackedListError(f"packed-folder entry {entry!r} is not a folder path followed by one /")
        folder = entry[:-1]
        try:
            check_path(folder)
        except PackError as exc:
            raise PackedListError(f"packed-folder entry {entry!r}: {exc}") from exc
        if entry in seen:
            raise PackedListError(f"packed folder {entry!r} is listed twice")
        seen.add(entry)
        under = [p for p in paths if p.startswith(entry)]
        if not under:
            raise PackedListError(f"packed folder {entry!r} holds no file of the deposit")
        for name, root in (("library root", constants.LIBRARY_ROOT), ("dependency root", constants.DEPENDENCY_ROOT)):
            if entry == root or entry.startswith(root) or root.startswith(entry):
                raise PackedListError(f"packed folder {entry!r} is, lies under, or contains the {name} {root}")
        code = [p for p in under if is_code(p)]
        if code:
            raise PackedListError(f"packed folder {entry!r} holds a code file: {code[0]}")
        named = [p for p in under if is_schema_named(p)]
        if named:
            raise PackedListError(f"packed folder {entry!r} holds a schema-named file: {named[0]}")
    for outer in entries:
        for inner in entries:
            if inner != outer and inner.startswith(outer):
                raise PackedListError(f"packed folder {inner!r} lies under packed folder {outer!r}")


def is_schema_named(path: str) -> bool:
    """A file or folder whose path or name the schema fixes (paper S2.1): the capsule, the salt
    file, everything under .certified/, and the capture code's files."""
    return (path == constants.CAPSULE_PATH or path == constants.SALT_FILE_PATH or path.startswith(".certified/")
            or path.rsplit("/", 1)[-1] in constants.CAPTURE_CODE_FILES)


def folder_of(path: str, folders: Iterable[str]) -> str | None:
    """The packed-folder entry a path lies under, or None."""
    return next((entry for entry in folders if path.startswith(entry)), None)


def subtree(files: Mapping[str, bytes], entry: str) -> dict[str, bytes]:
    """The files under a packed folder, by their paths from the folder (paper S2.1: pack(U) starts there)."""
    return {path[len(entry):]: data for path, data in files.items() if path.startswith(entry)}


def packed_bytes(files: Mapping[str, bytes], entry: str) -> bytes:
    """pack(U) for the packed folder: the bytes whose hash is the folder's one entry."""
    return pack(subtree(files, entry))


def with_entries(files: Mapping[str, bytes], folders: Iterable[str] | None = None) -> dict[str, bytes]:
    """The tree as the hashing rules see it: every file outside a packed folder as itself, and
    each packed folder as one entry, its path with the trailing slash, carrying pack(U)."""
    folders = list(packed_folders(files) if folders is None else folders)
    entries = {path: data for path, data in files.items() if folder_of(path, folders) is None}
    for entry in folders:
        entries[entry] = packed_bytes(files, entry)
    return entries


def entry_count(paths: Iterable[str], folders: Iterable[str]) -> int:
    """How many entries P* hashes separately: each file outside a packed folder, and each packed
    folder, once (the archive's entry ceiling counts these; rulebook.ceilings)."""
    folders = list(folders)
    return sum(1 for p in paths if folder_of(p, folders) is None) + len(folders)


def propose(paths: Iterable[str], minimum: int = PROPOSAL_MINIMUM_FILES, ceiling: int | None = None) -> list[str]:
    """Folders the software offers the author to pack (paper S2.2: the folders that hold the most
    files; the proposal is not part of the protocol): the shallowest folders holding at least
    `minimum` files that the rules allow, largest first. With a `ceiling` (the archive's entry
    ceiling, rulebook.ceilings), a tree whose
    entries would still exceed it gets further folders, the largest allowed ones first and down to
    two files, until the entries fit or no allowed folder is left (2026-10-18: files spread over
    many folders each under the minimum were refused with nothing proposed)."""
    paths = list(paths)
    counts = _folder_counts(paths)
    allowed = {entry: count for entry, count in counts.items() if _packable(paths, entry)}
    proposed = _shallowest([e for e, c in allowed.items() if c >= minimum], counts)
    if ceiling is None:
        return proposed
    rest = _shallowest([e for e, c in allowed.items() if c < minimum and c >= 2 and not any(e.startswith(o) for o in proposed)], counts)
    while rest and entry_count(paths, proposed) > ceiling:
        proposed.append(rest.pop(0))
    return proposed


def _folder_counts(paths: list[str]) -> dict[str, int]:
    """How many files each folder of the tree holds, at every depth, by its packed-folder spelling."""
    counts: dict[str, int] = {}
    for path in paths:
        parts = path.split("/")
        for depth in range(1, len(parts)):
            entry = "/".join(parts[:depth]) + PACKED_SUFFIX
            counts[entry] = counts.get(entry, 0) + 1
    return counts


def _packable(paths: list[str], entry: str) -> bool:
    try:
        check_packed_list(paths, [entry])
    except PackedListError:
        return False
    return True


def _shallowest(candidates: list[str], counts: dict[str, int]) -> list[str]:
    """The candidates no other candidate contains, largest first."""
    shallowest = [e for e in candidates if not any(o != e and e.startswith(o) for o in candidates)]
    return sorted(shallowest, key=lambda e: (-counts[e], e))
