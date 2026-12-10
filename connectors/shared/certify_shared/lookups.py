"""Small look-ups every connector shares: a deposit's state at the archive, and the certified file
among a version's files, by the fingerprint the repository holds for each."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from archive_service.service import Archive

Found = tuple[dict[str, Any], dict[str, Any], str]        # the deposit, the data file, its SHA-256


def archive_state(archive: Archive, deposit: dict[str, Any]) -> str | None:
    """The archive's state of the deposit's certificate; None before a certificate was submitted."""
    if not deposit.get("certificate_hash"):
        return None
    state = archive.submission_state(deposit["certificate_hash"])
    return state["state"] if state else None


def certified_file(files: Iterable[dict[str, Any]], sha256_of: Callable[[dict[str, Any]], str],
                   by_hash: dict[str, dict[str, Any]]) -> Found | None:
    """The first of a version's files whose fingerprint is one of the certified packed files
    (paper Appendix B: the publish gate's match), each file's fingerprint read by `sha256_of`."""
    for entry in files:
        datafile = entry.get("dataFile", entry)
        digest = sha256_of(datafile)
        if digest in by_hash:
            return by_hash[digest], datafile, digest
    return None
