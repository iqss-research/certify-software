"""The determinism tiers (paper Table 1; constants.json T1 rules; closure-report.json files).

T0: the two files have the same hash. T0-meta: the same hash after normalization. T1: every
paired number within relative tolerance 1e-9 (both zero match; one zero and one nonzero do
not; non-finite and missing values match only themselves). T1-reported: |a - b| <= 0.5 * 10^(e-3)
where 10^e <= max(|a|,|b|) < 10^(e+1), half a unit in the fourth significant place of the larger
magnitude. T2: a numeric or structural difference. TF: execution did not complete.

Two measures of a pair carry the numeric tiers. The relative difference |a - b| / max(|a|, |b|)
decides T1. The reported difference, |a - b| in units of the fourth significant place of the
larger magnitude, decides T1-reported: half a unit or less passes. Both are exact ratios,
computed in rational arithmetic and spelled as the nearest double, so that every implementation
records the same number, and the verdict is read from the recorded number. A parsed file records
the largest of each measure over its paired numbers and the pair behind it (closure-report.json),
so a checker recomputes the numbers without re-running anything.

Numbers arrive as the capture format spells them: C99 hexadecimal floating-point strings
(Python's float.hex() form), or as an integer pair for a ratio.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from decimal import Decimal
from fractions import Fraction

from . import constants

TIER_ORDER = {tier: i for i, tier in enumerate(constants.TIERS)}
T1_TOLERANCE = constants.T1_RELATIVE_TOLERANCE[0] / constants.T1_RELATIVE_TOLERANCE[1]
T1_REPORTED_TOLERANCE = constants.T1_REPORTED_TOLERANCE_UNITS[0] / constants.T1_REPORTED_TOLERANCE_UNITS[1]


def parse_number(value: object) -> float | None:
    """A captured number: a hex-float string, an integer, or an [numerator, denominator] pair.
    Returns None for a missing value; non-finite values come back as inf or nan."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError("a boolean is not a number")
    if isinstance(value, int):
        return float(value)
    if isinstance(value, str):
        lowered = value.lower()
        if lowered in ("nan", "-nan", "+nan"):
            return math.nan
        if lowered in ("inf", "+inf", "infinity", "+infinity"):
            return math.inf
        if lowered in ("-inf", "-infinity"):
            return -math.inf
        return float.fromhex(value)
    if isinstance(value, (list, tuple)) and len(value) == 2 and all(isinstance(v, int) for v in value):
        if value[1] == 0:
            raise ValueError("a ratio with denominator zero")
        return value[0] / value[1]
    raise ValueError(f"not a captured number: {value!r}")


def _special_match(a: float | None, b: float | None) -> bool | None:
    """True/False when either side is missing or non-finite (they match only themselves); None otherwise."""
    if a is None or b is None:
        return a is None and b is None
    if math.isnan(a) or math.isnan(b):
        return math.isnan(a) and math.isnan(b)
    if math.isinf(a) or math.isinf(b):
        return a == b
    return None


def relative_difference(a: float | None, b: float | None) -> float:
    """|a - b| / max(|a|, |b|) as an exact ratio spelled as the nearest double: 0 for equal values
    (both zero included), infinite when a missing or non-finite value meets anything but itself."""
    special = _special_match(a, b)
    if special is not None:
        return 0.0 if special else math.inf
    if a == b:
        return 0.0
    exact_a, exact_b = Fraction(a), Fraction(b)
    return float(abs(exact_a - exact_b) / max(abs(exact_a), abs(exact_b)))


def decimal_exponent(x: float) -> int:
    """The e with 10^e <= x < 10^(e+1), for finite x > 0, read off x's exact decimal expansion."""
    return Decimal(x).adjusted()


def reported_difference(a: float | None, b: float | None) -> float:
    """|a - b| in units of the fourth significant place of max(|a|, |b|), as an exact ratio spelled
    as the nearest double; the special cases as for the relative difference."""
    special = _special_match(a, b)
    if special is not None:
        return 0.0 if special else math.inf
    if a == b:
        return 0.0
    exact_a, exact_b = Fraction(a), Fraction(b)
    unit = Fraction(10) ** (decimal_exponent(max(abs(a), abs(b))) - (constants.T1_REPORTED_SIG_FIGS - 1))
    return float(abs(exact_a - exact_b) / unit)


def numeric_tier(relative_gap: object, reported_gap: object) -> str:
    """The tier a parsed file earns from its two recorded gaps: T1, T1-reported or T2. A missing
    or unreadable gap is a structural difference; T1 requires the T1-reported test as well."""
    relative, reported = parse_number(relative_gap), parse_number(reported_gap)
    if relative is None or reported is None or math.isnan(relative) or math.isnan(reported) or relative < 0 or reported < 0:
        return "T2"
    if reported > T1_REPORTED_TOLERANCE:
        return "T2"
    return "T1" if relative <= T1_TOLERANCE else "T1-reported"


def file_tier(raw_hashes: tuple[str, str], normalized_hashes: tuple[str, str] | None,
              relative_gap: object, reported_gap: object) -> str:
    """The tier one output file earns from the two closure runs (paper 2.2 and Table 1).

    Byte-identical is T0; identical after normalization is T0-meta; for a parsed format the two
    recorded gaps decide T1, T1-reported or T2; an unparsed difference (no gaps) is T2.
    """
    if raw_hashes[0] == raw_hashes[1]:
        return "T0"
    if normalized_hashes is not None and normalized_hashes[0] == normalized_hashes[1]:
        return "T0-meta"
    return numeric_tier(relative_gap, reported_gap)


def loosest(tiers: Sequence[str]) -> str:
    """The replication dataset's tier: the least stringent class that held for every file; T0 for none."""
    if not tiers:
        return "T0"
    return max(tiers, key=lambda t: TIER_ORDER[t])
