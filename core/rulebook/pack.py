"""pack() and its inverse, and the path rules (paper 2.1, Appendix C; pack.md).

pack(P*) lays a file tree out as one byte run: files in path-sorted order (bytewise, after
Unicode form C), each as a header line `path SP length SP 644` and a newline, then the raw
bytes. The mode is the constant 644 for every file, never read from disk, so pack is a pure
function of paths and bytes. A header line is parsed from the right because paths may
contain spaces. Directories are not carried.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Mapping

from . import constants
from .hashing import path_bytes, sha256_hex

_DECIMAL = re.compile(rb"^(0|[1-9][0-9]*)$")


class PackError(ValueError):
    """A tree that cannot be packed, or bytes that are not a packed tree."""


def check_path(path: str, *, require_nfc: bool = False) -> None:
    """The path rules of Appendix C. Raises PackError naming the rule broken.

    A path is put into Unicode form C by pack() itself, so a decomposed spelling is accepted
    here unless `require_nfc` is set (unpack sets it: pack never writes anything else).
    """
    if not isinstance(path, str) or path == "":
        raise PackError("a path is a non-empty string")
    if require_nfc and unicodedata.normalize("NFC", path) != path:
        raise PackError(f"path {path!r} is not in Unicode normalization form C")
    if any(ord(ch) < 0x20 for ch in path):
        raise PackError(f"path {path!r} contains a control character")
    if path.startswith("/"):
        raise PackError(f"path {path!r} is not relative to the dataset root")
    if path.endswith("/"):
        raise PackError(f"path {path!r} ends in a slash")
    for component in path.split("/"):
        if component == "":
            raise PackError(f"path {path!r} has an empty component")
        if component in (".", ".."):
            raise PackError(f"path {path!r} has a dot component")


def check_paths(paths: Iterable[str]) -> None:
    """Every path rule, plus the preflight rule that no two paths differ only in letter case."""
    seen: dict[str, str] = {}
    normalized: dict[str, str] = {}
    for path in paths:
        check_path(path)
        canonical = unicodedata.normalize("NFC", path)
        if canonical in normalized and normalized[canonical] != path:
            raise PackError(f"paths {normalized[canonical]!r} and {path!r} spell one name two ways")
        normalized[canonical] = path
        folded = canonical.casefold()
        if folded in seen and seen[folded] != canonical:
            raise PackError(f"paths {seen[folded]!r} and {path!r} differ only in letter case")
        seen[folded] = canonical


def pack(files: Mapping[str, bytes]) -> bytes:
    """The packed byte run of a tree given as path -> bytes."""
    check_paths(files.keys())
    out = bytearray()
    for path in sorted(files, key=path_bytes):
        data = files[path]
        if not isinstance(data, (bytes, bytearray)):
            raise PackError(f"the contents of {path!r} are not bytes")
        out += path_bytes(path) + b" " + str(len(data)).encode("ascii") + b" " + constants.PACK_MODE.encode("ascii") + b"\n"
        out += data
    return bytes(out)


def pack_hash(files: Mapping[str, bytes]) -> str:
    """H(P*) = H(pack(P*))."""
    return sha256_hex(pack(files))


def unpack(data: bytes) -> dict[str, bytes]:
    """pack's inverse: the tree as path -> bytes, or PackError if the bytes are not a packed tree."""
    files: dict[str, bytes] = {}
    pos = 0
    previous: bytes | None = None
    while pos < len(data):
        end = data.find(b"\n", pos)
        if end < 0:
            raise PackError(f"header line without a newline at byte {pos}")
        header = data[pos:end]
        fields = header.rsplit(b" ", 2)
        if len(fields) != 3:
            raise PackError(f"header line at byte {pos} does not have three fields")
        raw_path, raw_length, raw_mode = fields
        if raw_mode != constants.PACK_MODE.encode("ascii"):
            raise PackError(f"header line at byte {pos} has mode {raw_mode!r}, not {constants.PACK_MODE}")
        if not _DECIMAL.match(raw_length):
            raise PackError(f"header line at byte {pos} has a malformed length {raw_length!r}")
        try:
            path = raw_path.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PackError(f"header line at byte {pos} has a path that is not UTF-8") from exc
        check_path(path, require_nfc=True)
        if previous is not None and raw_path <= previous:
            raise PackError(f"paths out of order at byte {pos}: {path!r}")
        previous = raw_path
        length = int(raw_length)
        start = end + 1
        stop = start + length
        if stop > len(data):
            raise PackError(f"file {path!r} declares {length} bytes but the run ends early")
        files[path] = bytes(data[start:stop])
        pos = stop
    check_paths(files.keys())
    return files
