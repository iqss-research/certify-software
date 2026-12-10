"""Locating and pairing the numbers of a parsed output format for the numeric tiers (paper 2.2).

The paper leaves which formats are parsed, and how their numbers are located and paired, to the
schema, and the schema does not yet hold them. This is the DRAFT rule: text
formats only; every decimal number token in reading order, a date or a time of day not counting
as one (2026-10-21: a table header's clock line, read as 11, 30 and
23, stood in for a file's largest gap); paired by position; a different count of numbers is a
structural difference and yields no gap. For each of the rule book's two
measures of a pair (the relative difference for T1, the reported difference for T1-reported) the
file records the largest value over its pairs and the pair behind it, so that the closure report
carries what a checker needs to recompute the measurement.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from .spellings import CURRENT, Spellings
from .tiers import relative_difference, reported_difference

PARSED_EXTENSIONS = (".csv", ".tab", ".tsv", ".txt", ".tex", ".json", ".log", ".md")
NUMBER = re.compile(r"(?<![\w.])[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?(?![\w.])")
_MONTHS = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?"
# a date or a time of day, blanked before the numbers are read: an ISO date or date-time; R's date() form
# and stargazer's (Sun Oct 18 19:35:22 2026; Fri, Oct 17, 2026); a month name with a day and a year, either
# way round; and a time of day with or without seconds, fractions and AM/PM
DATE_OR_TIME = re.compile(r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[-+]\d{2}:?\d{2})?)?\b"
                          r"|\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*,?\s+" + _MONTHS + r"\s+\d{1,2}(?:\s+\d{2}:\d{2}:\d{2})?,?\s+\d{4}\b"
                          r"|\b" + _MONTHS + r"\s+\d{1,2},?\s+\d{4}\b"
                          r"|\b\d{1,2}\s+" + _MONTHS + r"\s+\d{4}\b"
                          r"|\b\d{1,2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:\s*[AaPp][Mm])?\b")


@dataclass(frozen=True)
class Gap:
    value: float
    pair: tuple[float, float] | None        # the two values behind the gap; None only when the file has no numbers


@dataclass(frozen=True)
class FileGaps:
    relative: Gap
    reported: Gap


def is_parsed(path: str) -> bool:
    return path.endswith(PARSED_EXTENSIONS)


def numbers_in(data: bytes, spellings: Spellings = CURRENT) -> list[float] | None:
    """The numbers of a text file in reading order, a date or a time of day left out under the
    current spellings (rulebook.spellings); None when the bytes are not text."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return [float(token) for token in NUMBER.findall(DATE_OR_TIME.sub(" ", text) if spellings.has("date-tokens") else text)]


def largest_gaps(first: Sequence[float], second: Sequence[float]) -> FileGaps | None:
    """The largest relative difference and the largest reported difference over the paired numbers,
    each with the pair that produced it; None when the two runs' numbers do not pair up."""
    if len(first) != len(second):
        return None
    relative = reported = Gap(0.0, None)
    for a, b in zip(first, second):
        relative = _larger(relative, relative_difference(a, b), (a, b))
        reported = _larger(reported, reported_difference(a, b), (a, b))
    return FileGaps(relative, reported)


def _larger(current: Gap, value: float, pair: tuple[float, float]) -> Gap:
    """The larger of the two; the first pair seen stands behind a gap no later pair exceeds."""
    if current.pair is None or value > current.value:
        return Gap(value, pair)
    return current


def hexfloat(value: float) -> str:
    """The canonical hex-float spelling (Python's float.hex; inf, -inf and nan spelled so)."""
    return float(value).hex()
