"""The dependency declaration file inside P* (paper 2.3; constants.json dependency_declaration_path):
one entry per line, `path-under-dependency-root SP locator SP hex64`. The author's code reads the
file at that path under the dependency root, never at the locator.

Two kinds of line (paper S2.3 and S3.5). A fetched dependency names a web address and the hash of
the bytes the program fetches to that path. A held file, confidential data the archive may not hold,
names `held:<custodian>/<source>@<version>` and the file's hash salted under the second salt file,
whose own hash P* declares in constants.HELD_SALT_HASH_PATH; nobody fetches it, the author (or the
facility) places it under the dependency root before the run.

A parser, shared by the author's program (which fetches what the file declares) and the checker
(findings 2 and 5); a line not of that form raises DeclarationError.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from . import constants
from .hashing import is_hex64


class DeclarationError(ValueError):
    """A line of the dependency declaration file that is not of the declared form."""


@dataclass(frozen=True)
class Declaration:
    path: str            # under the dependency root, where the fetched (or placed) file lands
    locator: str
    digest: str          # the bytes' hash; for a held file, salted under the second salt file

    @property
    def held(self) -> bool:
        return self.locator.startswith(constants.HELD_LOCATOR_PREFIX)

    @property
    def custodian(self) -> str | None:
        """The custodian a held file's locator names (`held:<custodian>/<source>@<version>`); None for
        a fetched dependency."""
        return _held_parts(self.locator)[0] if self.held else None

    @property
    def source(self) -> str | None:
        """The held data's source, as the locator names it; None for a fetched dependency."""
        return _held_parts(self.locator)[1] if self.held else None

    @property
    def version(self) -> str | None:
        """The held data's version or release; None for a fetched dependency."""
        return _held_parts(self.locator)[2] if self.held else None

    @property
    def facility_held(self) -> bool:
        """Held by a secure facility, whose custodian statement the archive requires (not the author)."""
        return self.held and self.custodian != constants.AUTHOR_CUSTODIAN


def declarations(files: Mapping[str, bytes]) -> list[Declaration]:
    """The declaration file's entries; empty when no file is declared."""
    data = files.get(constants.DEPENDENCY_DECLARATION_PATH)
    if data is None:
        return []
    # A byte that is not UTF-8 is replaced, not refused: the author's program fetches by this same
    # reading, so refusing here would change which paths the checker expects in M_0.
    return [_declaration(line) for line in data.decode("utf-8", errors="replace").splitlines() if line.strip()]


def _declaration(line: str) -> Declaration:
    head, _, digest = line.rpartition(" ")
    path, _, locator = head.partition(" ")
    if not path or not locator or not is_hex64(digest):
        raise DeclarationError(f"malformed dependency declaration line: {line!r}")
    if locator.startswith(constants.HELD_LOCATOR_PREFIX):
        _held_parts(locator)                                      # refuses a malformed held locator
    return Declaration(path, locator, digest)


def _held_parts(locator: str) -> tuple[str, str, str]:
    """(custodian, source, version) of `held:<custodian>/<source>@<version>`; each part non-empty."""
    body = locator[len(constants.HELD_LOCATOR_PREFIX):]
    custodian, slash, rest = body.partition("/")
    source, at, version = rest.rpartition("@")
    if not (slash and at and custodian and source and version):
        raise DeclarationError(f"malformed held-file locator {locator!r}: expected held:<custodian>/<source>@<version>")
    return custodian, source, version


def held_declarations(files: Mapping[str, bytes]) -> list[Declaration]:
    return [d for d in declarations(files) if d.held]


def fetched_declarations(files: Mapping[str, bytes]) -> list[Declaration]:
    return [d for d in declarations(files) if not d.held]


def held_summary(files: Mapping[str, bytes]) -> list[dict[str, str]]:
    """The held files as a record names them (the archive's deposit record, the repository's
    metadata, paper 3.5: "metadata naming the source and version"): path, custodian, source, version."""
    return [{"path": d.path, "custodian": d.custodian or "", "source": d.source or "", "version": d.version or ""}
            for d in held_declarations(files)]


def held_paths(files: Mapping[str, bytes]) -> set[str]:
    """The paths inside the scratch copy at which held files lie (under the dependency root)."""
    return {constants.DEPENDENCY_ROOT + d.path for d in held_declarations(files)}


def held_salt_hash(files: Mapping[str, bytes]) -> str | None:
    """H of the second salt file, as P* declares it; required when any file is held."""
    data = files.get(constants.HELD_SALT_HASH_PATH)
    declared = data.decode("ascii", errors="replace").strip() if data is not None else None
    if declared is not None and not is_hex64(declared):
        raise DeclarationError(f"{constants.HELD_SALT_HASH_PATH} is not one 64-character hash")
    if declared is None and held_declarations(files):
        raise DeclarationError(f"held files are declared but {constants.HELD_SALT_HASH_PATH} names no salt file")
    return declared


def declared_dependencies(files: Mapping[str, bytes]) -> dict[str, str]:
    """The declared dependencies as path-inside-the-scratch-copy -> hash (what M_0 adds to P*)."""
    return {constants.DEPENDENCY_ROOT + d.path: d.digest for d in declarations(files)}


def declared_external(files: Mapping[str, bytes]) -> list[list[str]]:
    """The declared dependencies as the certificate's dependency_audit.external spells them:
    [locator, hash] pairs, sorted."""
    return sorted([d.locator, d.digest] for d in declarations(files))
