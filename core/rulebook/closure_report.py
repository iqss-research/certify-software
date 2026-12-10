"""The closure report: what the two closure runs measured (paper 2.2; schema-v1/fields/closure-report.json).

A JSON document with `package_hash`, `s0`, `attempts`, `files` (per output path: `raw_hashes`,
`normalized_hashes` and, for a parsed format, the two gaps with the pair of values behind each:
`relative_gap`, `relative_pair`, `reported_gap`, `reported_pair`), `tier`, `values` (the two
runs' capture sequences) and `date_in_path`. The tier is recomputed file by file from it
(tiers.py) and the dataset's tier is the loosest; each recorded gap must be the difference its
pair gives, so the report is checked without re-running anything.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from .seeds import is_valid_seed
from .tiers import file_tier, loosest, parse_number, relative_difference, reported_difference

GAPS: tuple[tuple[str, str, Callable[[float | None, float | None], float]], ...] = (
    ("relative_gap", "relative_pair", relative_difference),
    ("reported_gap", "reported_pair", reported_difference),
)


def problems_with_shape(report: object) -> list[str]:
    """The report is an object; its `files`, when present, maps each path to an object whose raw
    hashes are a list and whose normalized hashes are a list or null. Only a report of this shape
    is read further."""
    if not isinstance(report, Mapping):
        return ["the closure report is not a JSON object"]
    files = report.get("files")
    if files is None:
        return []
    if not isinstance(files, Mapping):
        return ["the report's files is not an object of path -> entry"]
    return [problem for path, entry in files.items() for problem in _entry_shape_problems(path, entry)]


def _entry_shape_problems(path: str, entry: object) -> list[str]:
    if not isinstance(entry, Mapping):
        return [f"the report's entry for {path!r} is not an object"]
    if not isinstance(entry.get("raw_hashes") or [], list):
        return [f"the report's raw_hashes for {path!r} is not a list"]
    if not isinstance(entry.get("normalized_hashes") or [], list):
        return [f"the report's normalized_hashes for {path!r} is neither a list nor null"]
    return []


def problems_with_report(report: Mapping[str, Any], package_hash: str) -> list[str]:
    """The report names this deposit's H(P*) and a valid closure seed s0."""
    problems: list[str] = []
    if report.get("package_hash") != package_hash:
        problems.append("the report names a different H(P*) than the receipt")
    if not is_valid_seed(report.get("s0")):
        problems.append("the report's closure seed s0 is not a valid seed")
    return problems


def problems_with_gaps(path: str, entry: Mapping[str, Any]) -> list[str]:
    """A parsed file's entry carries both gaps or neither; each gap equals the difference recomputed
    from its pair; only a gap of zero may stand without a pair (a file with no numbers)."""
    problems: list[str] = []
    if (entry.get("relative_gap") is None) != (entry.get("reported_gap") is None):
        problems.append(f"the report's entry for {path!r} carries one of the two gaps without the other")
    for gap_key, pair_key, difference in GAPS:
        gap, pair = entry.get(gap_key), entry.get(pair_key)
        if gap is None:
            if pair is not None:
                problems.append(f"the report's entry for {path!r} has a {pair_key} but no {gap_key}")
            continue
        recorded = parse_number(gap)
        if pair is None:
            if recorded != 0.0:
                problems.append(f"the report's entry for {path!r} lacks the pair behind its {gap_key}")
            continue
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            problems.append(f"the report's {pair_key} for {path!r} is not a pair of numbers")
            continue
        recomputed = difference(parse_number(pair[0]), parse_number(pair[1]))
        if recomputed != recorded:
            problems.append(f"the report's {gap_key} for {path!r} is {gap}, its pair gives {recomputed.hex()}")
    return problems


def tier_of_entry(entry: Mapping[str, Any]) -> str:
    """The tier one file's entry earns from the two closure runs; ValueError when it lacks the two raw hashes."""
    raw = tuple(entry.get("raw_hashes") or ())
    if len(raw) != 2:
        raise ValueError("the entry lacks the two raw hashes")
    normalized = entry.get("normalized_hashes")
    return file_tier(raw, tuple(normalized) if normalized else None, entry.get("relative_gap"), entry.get("reported_gap"))


def tier_of_report(report: Mapping[str, Any]) -> tuple[str, list[str]]:
    """The tier the report's files earn, and the entries that could not be read or do not hold together."""
    problems: list[str] = []
    tiers: list[str] = []
    for path, entry in (report.get("files") or {}).items():
        try:
            tier = tier_of_entry(entry)
        except ValueError:
            problems.append(f"the report's entry for {path!r} lacks the two raw hashes")
            continue
        problems.extend(problems_with_gaps(path, entry))
        tiers.append(tier)
    return loosest(tiers), problems


def disclosure(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The per-output disclosure a disclosed-T2 certificate rests on (paper S2.2): for every file
    the closure pair wrote, its tier, its two raw and normalized hashes, and its two gaps as
    numbers, so a reader sees which outputs the pair disagreed on and by how much."""
    rows: list[dict[str, Any]] = []
    files = report.get("files") if isinstance(report.get("files"), Mapping) else {}
    for path in sorted(files):
        entry = files[path]
        if not isinstance(entry, Mapping):
            continue
        try:
            tier = tier_of_entry(entry)
        except ValueError:
            continue
        rows.append({"path": path, "tier": tier, "raw_hashes": list(entry.get("raw_hashes") or []),
                     "normalized_hashes": list(entry.get("normalized_hashes") or []),
                     "relative_gap": _gap_as_number(entry.get("relative_gap")), "reported_gap": _gap_as_number(entry.get("reported_gap"))})
    return rows


def _gap_as_number(value: object) -> float | None:
    if value is None:
        return None
    try:
        return parse_number(value)
    except ValueError:
        return None
