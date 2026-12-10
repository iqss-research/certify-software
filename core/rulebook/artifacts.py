"""The artifact manifest (paper S2.3, S9; certificate.json dependency_audit.artifacts): every file
of the vendored library root, and of the container image when one is in hand, that the audit
cannot read as text, each with the digest the schema's public registry (CRAN, PyPI, the image
registry) publishes for it, or null. The check recomputes the list from the files in hand
(finding 5); the count of unmatched files sits on the metadata field.

The registry digest comes from the lookup in registry.py: the published SHA-256 of the
distribution file (the wheel, the CRAN binary) that holds the same bytes at the same path, spelled
`sha256:` and the hex digits (DRAFT for the schema). The author's program fills the manifest at
closing; the checker compares the paths offline (5.9) and confirms the digests when the reader
allows the network (5.9a). The image's files are not covered yet (5.9b)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .audit import as_text
from .classify import under_library_root
from .registry import Lookup


def artifact_paths(files: Mapping[str, bytes]) -> list[str]:
    """The files under the library root the audit cannot read as text, in path order."""
    return sorted(path for path, data in files.items() if under_library_root(path) and as_text(data) is None)


def artifact_manifest(files: Mapping[str, bytes], lookup: Lookup | None = None) -> list[list[Any]]:
    """[path, registry digest or null] per artifact: with a lookup, the digest the index publishes
    for the distribution file holding the same bytes at that path; null without one or without a match."""
    return [[path, lookup.digest_for(path, files[path]) if lookup is not None else None] for path in artifact_paths(files)]


def manifest_problems(recorded: list[Any], files: Mapping[str, bytes]) -> list[str]:
    """How the certificate's manifest differs from the one recomputed from the files in hand: the
    paths must be the same set; a recorded registry digest cannot be checked offline and is noted."""
    recorded_paths = sorted(str(entry[0]) for entry in recorded if isinstance(entry, list) and entry)
    recomputed = artifact_paths(files)
    problems: list[str] = []
    missing = sorted(set(recomputed) - set(recorded_paths))
    extra = sorted(set(recorded_paths) - set(recomputed))
    if missing:
        problems.append(f"files the audit cannot read as text that the certificate's manifest leaves out: {missing[:3]}")
    if extra:
        problems.append(f"entries of the certificate's manifest that are not such files in the deposit: {extra[:3]}")
    return problems


def recorded_digests(recorded: list[Any]) -> int:
    """How many entries carry a registry digest (checked against the registry only with a lookup)."""
    return sum(1 for entry in recorded if isinstance(entry, list) and len(entry) == 2 and entry[1] is not None)


def digest_problems(recorded: list[Any], files: Mapping[str, bytes], lookup: Lookup) -> tuple[list[str], list[str], int]:
    """With the registry asked: the recorded digests the index refutes (it publishes that very file,
    and the file holds other bytes at that path), the recorded digests it can no longer confirm (it
    publishes another file for the package now, or could not be asked: the indexes change, CRAN
    keeps binaries of the current version only), and how many entries recorded as matching none
    would match now. A recorded null is never held against the certificate."""
    refuted: list[str] = []
    unconfirmed: list[str] = []
    would_match = 0
    for entry in recorded:
        if not (isinstance(entry, list) and len(entry) == 2 and isinstance(entry[0], str)) or entry[0] not in files:
            continue                                   # the paths are finding 5.9's business
        path, digest = entry
        match = lookup.match(path, files[path])
        if digest is None:
            would_match += match.digest is not None
        elif match.published == digest and not match.same:
            refuted.append(f"{path}: the index's file holds other bytes at that path than the deposit")
        elif match.published != digest:
            unconfirmed.append(path)
    return refuted, unconfirmed, would_match
