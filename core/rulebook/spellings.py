"""The spellings a certificate was written under (2026-10-21: a certificate sealed
under an earlier build failed finding 2.9 under a later spelling; a certificate is judged by the
rules of its build). Version 1 fixes the rules; their spellings live
in the schema and changed during the draft period. The author's program writes with the current
spellings and records their names in kappa (`spellings`); the checker and the archive's gate read
a certificate with the spellings its kappa names, so a later change never fails an earlier
certificate. A kappa without the field is from before the field: it is read with the spellings
before the first change listed here. A name this program does not know is from a later build; it
is noted, and the findings it governs are judged with what this program has. The schema's
fingerprint (the certificate's schema hash) is the eventual mechanism; until the paper's authors
print it, this list stands in (DRAFT)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

FIELD = "spellings"            # kappa's field: the names of the changes in force when the certificate was closed


@dataclass(frozen=True)
class SpellingChange:
    name: str
    since: str                 # the day the change was released, for the reader
    what: str


CHANGES = (
    SpellingChange("held-folder-read", "2026-10-20", "a path under the dependency root named anywhere in a script is a read, and a held folder "
                   "counts as read with or without its slash (audit-patterns/README.md DRAFT-4)"),
    SpellingChange("working-folder-reads", "2026-10-21", "a reference, a write or a directory change is read from the folder the script's own "
                   "setwd() or chdir() named before it"),
    SpellingChange("table-header-lines", "2026-10-21", "stargazer's and xtable's header lines are dropped from .txt and .log files "
                   "(normalization.md DRAFT-5)"),
    SpellingChange("pdf-indirect-length", "2026-10-21", "the integer object an inflated stream's indirect /Length names is zero-filled "
                   "(normalization.md DRAFT-5)"),
    SpellingChange("date-tokens", "2026-10-21", "a date or a time of day is not a number"),
    SpellingChange("version-call-exempt", "2026-10-22", "an observed interpreter asked only for its version or its help ran no code and needs "
                   "no hook record, so it is not an unhooked process (parallelly asks Rscript --version while setting up workers)"),
    SpellingChange("reseed-tail-hashed", "2026-10-26", "an author's reseed request that is not a whole number from 0 to 2^64 - 1 "
                   "contributes H(its printed spelling), 32 bytes, so no text shares a tail with a number; an absent request is "
                   "spelled null and a fractional number by its bare hex-float text (hashing.md DRAFT-3)"),
)
KNOWN = {change.name: change for change in CHANGES}


@dataclass(frozen=True)
class Spellings:
    """The set of changes in force: `has(name)` is how a rule asks which spelling to use."""
    names: frozenset[str]

    def has(self, name: str) -> bool:
        return name in self.names

    def as_list(self) -> list[str]:
        return sorted(self.names)


CURRENT = Spellings(frozenset(KNOWN))                   # what the author's program writes with
BEFORE_THE_FIELD = Spellings(frozenset())               # a certificate from before kappa carried the field


def from_names(names: Iterable[str]) -> Spellings:
    return Spellings(frozenset(names))


def from_capsule(capsule: Mapping[str, Any] | None) -> tuple[Spellings, str]:
    """The spellings a certificate's kappa names, and one line for the report: the current ones,
    the ones before the field, or a named set with later names set aside."""
    names = capsule.get(FIELD) if isinstance(capsule, Mapping) else None
    if names is None:
        return BEFORE_THE_FIELD, (f"spellings: kappa names none, so the certificate is read with the spellings before {CHANGES[0].since}; "
                                  f"set aside: {', '.join(c.name for c in CHANGES)}")
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        return BEFORE_THE_FIELD, "spellings: kappa's field is not a list of names; the certificate is read with the spellings before the field"
    known = frozenset(n for n in names if n in KNOWN)
    unknown = sorted(n for n in names if n not in KNOWN)
    set_aside = sorted(set(KNOWN) - known)
    line = f"spellings: as kappa names them ({len(known)} of {len(KNOWN)} known changes in force"
    line += f"; set aside: {', '.join(set_aside)}" if set_aside else ""
    line += f"; from a later build, unknown here: {', '.join(unknown)}" if unknown else ""
    return Spellings(known), line + ")"
