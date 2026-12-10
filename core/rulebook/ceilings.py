"""The archive's three ceilings on one deposit (paper S3.1, S2.1 and S3.2; the supplement's revision of 8 December
2026): the size of the closed copy P* in bytes (C_size), its number of entries (C_files: each file
outside a packed folder, each packed folder once), and the largest written file kept in full as a
blob (C_blob; above it only the hash is kept, except capture files).

Version 1 fixed the three as protocol constants (one gigabyte, 100,000 and 200 megabytes) until
8 December 2026. Now each archive chooses its own: it publishes them in its health answer, writes
the values applied to a deposit into the receipt it signs, and refuses at the door what is above
them. The author's program asks the archive before closing and keeps the certified run's blobs by
the receipt's value; a reader checks P* against the receipt's values (finding 1, part 1.9) and
reads which outputs were kept by hash alone from the certificate's oversize list. The former
constants remain in two roles: the placeholders the program uses until the archive is determined
(the wording of 8 December 2026: "until the archive is determined, the program uses a 1GB
cap as a placeholder"), and the rule for a receipt from before the field. Spelling DRAFT until the schema names it (fields/receipt.json
`ceilings`).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

FORMER_SIZE_BYTES = 1_000_000_000      # C_size, C_files and C_blob as version 1 fixed them until 8 December 2026
FORMER_ENTRIES = 100_000
FORMER_BLOB_BYTES = 200_000_000
FIELDS = ("size_bytes", "entries", "blob_bytes")


class CeilingsError(ValueError):
    """A ceilings object that is not three positive integers under the three names."""


@dataclass(frozen=True)
class Ceilings:
    """Three values, and where they came from: two values are equal when their numbers are,
    whatever their source (the source only shapes a refusal's sentence, `whose`)."""
    size_bytes: int
    entries: int
    blob_bytes: int
    archive: str | None = field(default=None, compare=False)   # the address the values were read from; None for no archive named
    published: bool = field(default=True, compare=False)      # False for the former constants (assumed, or an archive that publishes none)

    @classmethod
    def former(cls, archive: str | None = None) -> "Ceilings":
        """The three values version 1 fixed until 8 December 2026: the program's placeholders until
        the archive is determined, the rule for a receipt from before the field, and what an archive
        that publishes none (from before the field) holds deposits to."""
        return cls(FORMER_SIZE_BYTES, FORMER_ENTRIES, FORMER_BLOB_BYTES, archive, published=False)

    @classmethod
    def from_mapping(cls, m: object, archive: str | None = None, where: str = "the ceilings") -> "Ceilings":
        """{"size_bytes", "entries", "blob_bytes"}, each a positive integer, nothing else."""
        if not isinstance(m, Mapping):
            raise CeilingsError(f"{where} is not an object")
        extra = sorted(set(m) - set(FIELDS))
        if extra:
            raise CeilingsError(f"{where} carries unknown names: {', '.join(extra)}")
        values = []
        for name in FIELDS:
            value = m.get(name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise CeilingsError(f"{where}: {name} is {value!r}, not a positive integer")
            values.append(value)
        return cls(values[0], values[1], values[2], archive)

    @classmethod
    def from_health(cls, health: Mapping[str, Any], archive: str) -> "Ceilings":
        """What an archive's health answer publishes under `ceilings`; an archive from before
        8 December 2026 publishes none and holds deposits to the former constants."""
        published = health.get("ceilings")
        if published is None:
            return cls.former(archive)
        return cls.from_mapping(published, archive, f"the ceilings the archive at {archive} publishes")

    @classmethod
    def from_receipt(cls, receipt: Mapping[str, Any]) -> "Ceilings":
        """The values the receipt names, or the former constants for a receipt from before the field."""
        named = receipt.get("ceilings")
        return cls.former() if named is None else cls.from_mapping(named, where="the receipt's ceilings")

    def to_mapping(self) -> dict[str, int]:
        return {"size_bytes": self.size_bytes, "entries": self.entries, "blob_bytes": self.blob_bytes}

    @property
    def whose(self) -> str:
        """Where the values come from, for a refusal's sentence."""
        if self.archive is None:
            return "placeholders until the archive is determined; pass --archive to use the archive's own"
        if not self.published:
            return f"the former protocol constants, which the archive at {self.archive} holds deposits to (it publishes none yet)"
        return f"the ceilings the archive at {self.archive} publishes"
