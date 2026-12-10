"""The scratch copy (paper 3.2): a fresh working copy of the closed tree, its manifests, and the
write-set two manifests define. The author's run engine and the re-execution check share them."""

from __future__ import annotations

import unicodedata
from collections.abc import Mapping
from pathlib import Path

from . import constants
from .hashing import file_digest


class ScratchError(ValueError):
    """A file that would be written outside the scratch copy."""


def write_tree(root: Path, files: Mapping[str, bytes]) -> None:
    """Writes each file under root; refuses any path that resolves outside it."""
    base = root.resolve()
    for path, data in files.items():
        target = (root / path).resolve()
        if not target.is_relative_to(base) or target == base:
            raise ScratchError(f"the path {path!r} would be written outside the scratch copy")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def manifest_of(root: Path, salt: bytes | None = None, fixed: Mapping[str, str] | None = None) -> dict[str, str]:
    """M_i: every regular file of the scratch copy with its hash (symbolic links are not listed).
    Under a restricted deposit's salt file R every hash is salted (paper S9); a held file (paper
    S3.5) keeps the hash its declaration carries, since its bytes are never hashed under R. A
    packed folder the copy's packed-folder list names (paper S2.1) is one entry, its path with a
    trailing slash, hashed over the folder packed as a tree of its own."""
    from .packed import folder_of, packed_bytes, parse_list            # the list travels inside the copy
    manifest: dict[str, str] = {}
    pinned = fixed or {}
    list_file = root / constants.PACKED_FOLDER_LIST_PATH
    folders = parse_list(list_file.read_bytes()) if list_file.is_file() else []
    folders += [entry for entry in pinned if entry.endswith("/") and entry not in folders]     # a held folder: its entry carries the declared commitment
    packed_files: dict[str, dict[str, bytes]] = {entry: {} for entry in folders}
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        relative = unicodedata.normalize("NFC", path.relative_to(root).as_posix())
        entry = folder_of(relative, folders)
        if entry is not None:
            packed_files[entry][relative] = path.read_bytes()
            continue
        manifest[relative] = pinned[relative] if relative in pinned else file_digest(relative, path.read_bytes(), salt)
    for entry, files in packed_files.items():
        manifest[entry] = pinned[entry] if entry in pinned else file_digest(entry, packed_bytes(files, entry), salt)
    return manifest


def manifest_difference(before: Mapping[str, str], after: Mapping[str, str]) -> dict[str, tuple[str | None, str | None]]:
    """A step's write-set (paper S3.2): the files that differ between two manifests, each as
    (hash before, hash after); a deletion has None after, a new file None before."""
    return {p: (before.get(p), after.get(p)) for p in set(before) | set(after) if before.get(p) != after.get(p)}
