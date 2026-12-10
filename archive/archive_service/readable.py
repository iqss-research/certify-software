"""The oldest certificate-software version that can read what the archive issues (December 2026).

A rotation that gives the signing key its ML-DSA-87 half and its one-way chain changes the spelling
of every receipt and head issued afterwards; a program from before the change rejects fields it
does not know, so an author on it would deposit and then fail at the next step. The archive
therefore keeps a floor, the oldest readable version, and refuses a deposit from an older program
at the door, with the word to update. The floor is not the key log's recognition: a build stays
recognized for the certificates it already has in flight; the floor only stops new deposits.
"""

from __future__ import annotations

import re

__all__ = ["is_older", "refusal", "version_key"]

_NUMBER = re.compile(r"\d+")


def version_key(version: str) -> tuple[int, ...]:
    """A version as the integers its dotted parts start with ("0.2.0" -> (0, 2, 0); "0.3.0rc1" -> (0, 3, 0));
    a part without a number counts as 0."""
    parts = version.strip().split(".")
    numbers = [_NUMBER.match(part) for part in parts]
    key = tuple(int(m.group()) if m else 0 for m in numbers)
    while len(key) > 1 and key[-1] == 0:
        key = key[:-1]
    return key or (0,)


def is_older(version: str, floor: str) -> bool:
    return version_key(version) < version_key(floor)


def refusal(version: str, floor: str) -> str:
    return (f"the certify program {version} is older than {floor}, the oldest that can read this archive's receipts; "
            "install the program the site serves now, then close, deposit and run again")
