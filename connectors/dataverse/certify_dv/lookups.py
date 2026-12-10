"""The Dataverse side of the shared look-ups: a file's fingerprint as Dataverse holds it, and the
certified file among a version's files, read with it."""
from __future__ import annotations

from typing import Any

from certify_shared.lookups import Found
from certify_shared.lookups import certified_file as _certified_file
from rulebook.hashing import sha256_hex

from .access import DatasetAccess


def file_sha256(access: DatasetAccess, datafile: dict[str, Any]) -> str:
    """The SHA-256 of a file Dataverse holds: from its stored checksum when Dataverse computes
    SHA-256, otherwise by downloading the bytes."""
    checksum = datafile.get("checksum") or {}
    if str(checksum.get("type", "")).upper().replace("_", "-") == "SHA-256" and checksum.get("value"):
        return str(checksum["value"]).lower()
    return sha256_hex(access.download_file(datafile["id"]))


def certified_file(access: DatasetAccess, files: list[dict[str, Any]], by_hash: dict[str, dict[str, Any]]) -> Found | None:
    """The first of a version's files whose fingerprint is one of the certified packed files."""
    return _certified_file(files, lambda datafile: file_sha256(access, datafile), by_hash)
