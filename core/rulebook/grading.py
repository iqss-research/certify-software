"""Comparing one output file written twice (paper 2.2, Table 1; closure-report.json): the two raw
hashes, the two normalized hashes and, for a parsed format, the two gaps with the pairs behind
them; the tier the file earns. Closing grades the two closure runs with it, and the re-execution
check compares a re-run's file with the stored one by the same rule."""

from __future__ import annotations

from dataclasses import dataclass

from .hashing import sha256_hex
from .normalization import normalize
from .numbers import FileGaps, Gap, hexfloat, is_parsed, largest_gaps, numbers_in
from .spellings import CURRENT, Spellings
from .tiers import file_tier

EMPTY_HASH = sha256_hex(b"")


@dataclass(frozen=True)
class FileComparison:
    raw_hashes: tuple[str, str]
    normalized_hashes: tuple[str, str]
    gaps: FileGaps | None               # None for an unparsed format or numbers that do not pair
    tier: str

    def to_mapping(self) -> dict[str, object]:
        """The report's entry: the hashes, and each gap as hex-float text with its pair spelled the same way."""
        relative, reported = (self.gaps.relative, self.gaps.reported) if self.gaps is not None else (None, None)
        return {"raw_hashes": list(self.raw_hashes), "normalized_hashes": list(self.normalized_hashes),
                "relative_gap": spelled_gap(relative), "relative_pair": spelled_pair(relative),
                "reported_gap": spelled_gap(reported), "reported_pair": spelled_pair(reported)}


def spelled_gap(gap: Gap | None) -> str | None:
    return hexfloat(gap.value) if gap is not None else None


def spelled_pair(gap: Gap | None) -> list[str] | None:
    return [hexfloat(gap.pair[0]), hexfloat(gap.pair[1])] if gap is not None and gap.pair is not None else None


def compare_file(path: str, first: bytes, second: bytes, spellings: Spellings = CURRENT) -> FileComparison:
    raw = (sha256_hex(first), sha256_hex(second))
    normalized_first, normalized_second = normalize(path, first, spellings), normalize(path, second, spellings)
    normalized = (sha256_hex(normalized_first), sha256_hex(normalized_second))
    gaps = None
    if raw[0] != raw[1] and normalized[0] != normalized[1] and is_parsed(path):
        a, b = numbers_in(normalized_first, spellings), numbers_in(normalized_second, spellings)
        if a is not None and b is not None:
            gaps = largest_gaps(a, b)
    relative, reported = (gaps.relative, gaps.reported) if gaps is not None else (None, None)
    return FileComparison(raw, normalized, gaps, file_tier(raw, normalized, spelled_gap(relative), spelled_gap(reported)))


def compare_by_hash(first_hash: str | None, second_hash: str | None) -> FileComparison:
    """A file whose bytes are not in hand (above the ceiling, or written by one run only): judged
    by its hashes alone, a missing side recorded as the hash of the empty byte run (DRAFT)."""
    hashes = (first_hash or EMPTY_HASH, second_hash or EMPTY_HASH)
    return FileComparison(hashes, hashes, None, "T0" if first_hash == second_hash else "T2")
