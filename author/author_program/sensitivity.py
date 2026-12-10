"""The continuous two-seed diagnostic (paper 2.2; Appendix C, "Seed sensitivity: grouping and
pairing"; hashing.md; constants.json continuous_sensitivity_rule): the first closure run under
s0 is the baseline, the certified run under s the comparison. Only unique captured command
identities are paired; everything that cannot be paired or measured is reported as coverage,
never as zero movement."""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from rulebook.tiers import parse_number

from rulebook.numbers import hexfloat

SCHEMA = "continuous-seed-sensitivity-v1"
SCOPE = "captured coefficients with unique command identities; not article-wide coverage"
Identity = tuple[Any, ...]


def identity(record: Mapping[str, Any]) -> Identity:
    """Step, script, source line, command, dependent variable, and the set of coefficient names."""
    return (record["step"], record["script"], record["line"], record["command"], record["dependent_variable"],
            tuple(sorted(record["coefficients"])))


def diagnostic(baseline: Sequence[Mapping[str, Any]], comparison: Sequence[Mapping[str, Any]], baseline_seed: int,
               comparison_seed: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """The full record (with rows) and its summary, as certificate.json spells them."""
    baseline_ids, comparison_ids = Counter(identity(r) for r in baseline), Counter(identity(r) for r in comparison)
    ambiguous = sum(n for n in baseline_ids.values() if n > 1) + sum(n for n in comparison_ids.values() if n > 1)
    unique_baseline = {identity(r): r for r in baseline if baseline_ids[identity(r)] == 1}
    unique_comparison = {identity(r): r for r in comparison if comparison_ids[identity(r)] == 1}
    paired_ids = sorted(set(unique_baseline) & set(unique_comparison), key=repr)
    unpaired = len(set(unique_baseline) ^ set(unique_comparison))
    rows: list[dict[str, Any]] = []
    invalid = 0
    for key in paired_ids:
        measured, bad = _rows_for(unique_baseline[key], unique_comparison[key])
        rows.extend(measured)
        invalid += bad
    standardized = [r for r in rows if r["movement_in_baseline_se"] is not None]
    movements = [parse_number(r["movement_in_baseline_se"]) for r in standardized]
    state, reason = _state(rows, baseline_seed, comparison_seed)
    summary = {
        "schema": SCHEMA, "state": state, "reason": reason, "scope": SCOPE,
        "baseline_seed": baseline_seed, "comparison_seed": comparison_seed,
        "baseline_records": len(baseline), "comparison_records": len(comparison),
        "paired_coefficients": len(rows), "standardized_coefficients": len(standardized),
        "ambiguous_records": ambiguous, "unpaired_records": unpaired, "invalid_coefficients": invalid,
        "max_movement_in_baseline_se": hexfloat(max(movements)) if movements else None,
    }
    return dict(summary, rows=rows), summary


def _state(rows: list[dict[str, Any]], baseline_seed: int, comparison_seed: int) -> tuple[str, str | None]:
    if baseline_seed == comparison_seed:
        return "unevaluated", "same_seed_comparison"
    if not rows:
        return "unevaluated", "no_comparable_captured_estimates"
    return "measured", None


def _rows_for(base: Mapping[str, Any], other: Mapping[str, Any]) -> tuple[list[dict[str, Any]], int]:
    """One row per coefficient of a paired identity; a coefficient with an invalid value counts as invalid, not as a row."""
    rows: list[dict[str, Any]] = []
    invalid = 0
    for name in sorted(base["coefficients"]):
        b, c = _finite(base["coefficients"].get(name)), _finite(other["coefficients"].get(name))
        if b is None or c is None:
            invalid += 1
            continue
        b_se, c_se = _finite((base.get("standard_errors") or {}).get(name)), _finite((other.get("standard_errors") or {}).get(name))
        movement = abs(c - b)
        rows.append({
            "step": base["step"], "script": base["script"], "line": base["line"], "command": base["command"],
            "dependent_variable": base["dependent_variable"], "coefficient": name,
            "baseline": hexfloat(b), "comparison": hexfloat(c), "absolute_movement": hexfloat(movement),
            "movement_in_baseline_se": hexfloat(movement / b_se) if b_se is not None and b_se > 0 else None,
            "baseline_se": hexfloat(b_se) if b_se is not None else None,
            "comparison_se": hexfloat(c_se) if c_se is not None else None,
            "standard_error_absolute_movement": hexfloat(abs(c_se - b_se)) if b_se is not None and c_se is not None else None,
        })
    return rows, invalid


def _finite(value: object) -> float | None:
    try:
        number = parse_number(value)
    except (ValueError, TypeError):
        return None
    return number if number is not None and math.isfinite(number) else None
