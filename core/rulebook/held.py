"""Held files (paper S3.5): confidential data the archive may not hold, declared in P* with a
locator naming the custodian and a hash salted under a second salt file kept with the data.
For every run the author's program places them under the dependency root of the scratch copy,
after checking each against its declaration; it never packs them, never stores their bytes, and
stops a run whose step changes one."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import unicodedata
from pathlib import Path

from . import constants
from .declarations import DeclarationError, held_declarations, held_salt_hash
from .pack import pack, unpack
from .hashing import held_file_digest, sha256_hex


class HeldError(Exception):
    """A held file that cannot be placed as declared."""


@dataclass
class HeldFiles:
    files: dict[str, bytes] = field(default_factory=dict)      # placed path (under the dependency root) -> bytes
    digests: dict[str, str] = field(default_factory=dict)      # placed path -> the declared, hiding commitment the manifests carry


def folder_bytes(folder: Path) -> bytes:
    """pack(U) of a held folder as supplied (paper S3.5, 12 October 2026: a held folder is declared
    as one entry, one hiding commitment over the folder packed as a tree): every regular file under
    it, by its path from the folder, in Unicode form C; symbolic links are neither followed nor listed."""
    files: dict[str, bytes] = {}
    for path in sorted(folder.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        files[unicodedata.normalize("NFC", path.relative_to(folder).as_posix())] = path.read_bytes()
    return pack(files)


def held_files(closed: Mapping[str, bytes], sources: Mapping[str, Path], held_salt: bytes | None) -> HeldFiles:
    """The held files for a run: each declared file read from the local path the author named for
    its declared path and checked, under the held salt file, against its declaration. Every
    declared file must be given, nothing undeclared may be, and the salt file must be the one P*
    declares. A held folder (a declared path ending in /) is given as a folder: its files are
    placed under the entry and the entry carries the declared commitment."""
    try:
        declared = {d.path: d for d in held_declarations(closed)}
        declared_salt_hash = held_salt_hash(closed)
    except DeclarationError as exc:
        raise HeldError(str(exc)) from exc
    if not declared and not sources:
        return HeldFiles()
    unknown = sorted(set(sources) - set(declared))
    if unknown:
        raise HeldError(f"{unknown[0]!r} is not a declared held file; {constants.DEPENDENCY_DECLARATION_PATH} declares {sorted(declared)}")
    missing = sorted(set(declared) - set(sources))
    if missing:
        raise HeldError(f"the declared held file {missing[0]!r} was not given; name its file with --held {missing[0]}=<file>")
    if held_salt is None:
        raise HeldError("the held salt file is needed to check the held files against their declaration; name it with --held-salt")
    if sha256_hex(held_salt) != declared_salt_hash:
        raise HeldError(f"the held salt file is not the one {constants.HELD_SALT_HASH_PATH} declares")
    held = HeldFiles()
    for path, source in sources.items():
        placed = constants.DEPENDENCY_ROOT + path
        if path.endswith("/"):
            if not Path(source).is_dir():
                raise HeldError(f"the held folder {path!r} needs a folder on this computer; {source} is not one")
            data = folder_bytes(Path(source))
        else:
            try:
                data = Path(source).read_bytes()
            except OSError as exc:
                raise HeldError(f"the held file {path!r} cannot be read from {source}: {exc}") from exc
        if held_file_digest(placed, data, held_salt) != declared[path].digest:
            raise HeldError(f"the {'folder' if path.endswith('/') else 'file'} given for the held {'folder' if path.endswith('/') else 'file'} "
                            f"{path!r} does not hash to its declaration under the held salt file; it is not the declared version, or the salt file is another")
        if path.endswith("/"):
            for relative, content in unpack(data).items():
                held.files[placed + relative] = content
        else:
            held.files[placed] = data
        held.digests[placed] = declared[path].digest
    return held


@dataclass(frozen=True)
class HeldGuard:
    """The held files' bytes as placed, so a step that changes or removes one is caught."""
    hashes: dict[str, str]

    def changed(self, root: Path) -> list[str]:
        altered = []
        for placed, digest in self.hashes.items():
            path = root / placed
            if not path.is_file() or sha256_hex(path.read_bytes()) != digest:
                altered.append(placed)
        return sorted(altered)


def held_guard(held: HeldFiles) -> HeldGuard:
    return HeldGuard({path: sha256_hex(data) for path, data in held.files.items()})
