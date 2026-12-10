"""Grading the two closure runs (paper 2.2, Table 1; closure-report.json): every written file
compared by the rule book's rule (rulebook.grading), the dataset's tier, and the date-in-path
check behind refusal vii."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime, timezone

from rulebook.grading import FileComparison, compare_by_hash, compare_file
from rulebook.hashing import path_bytes
from rulebook.tiers import loosest

DATE_FORMS = ("%Y-%m-%d", "%Y%m%d", "%Y_%m_%d", "%Y.%m.%d", "%d-%m-%Y", "%m-%d-%Y", "%H-%M-%S", "%H_%M_%S", "%H.%M.%S", "%Y-%m-%dT%H")


def compare_outputs(first: Mapping[str, str], second: Mapping[str, str], first_bytes: Mapping[str, bytes],
                    second_bytes: Mapping[str, bytes]) -> dict[str, FileComparison]:
    """Every file either run wrote, by path: compared byte by byte when both runs' bytes are in
    hand, by hash otherwise. `first` and `second` are the runs' outputs as path -> hash."""
    comparisons: dict[str, FileComparison] = {}
    for path in sorted(set(first) | set(second), key=path_bytes):
        if path in first_bytes and path in second_bytes:
            comparisons[path] = compare_file(path, first_bytes[path], second_bytes[path])
        else:
            comparisons[path] = compare_by_hash(first.get(path), second.get(path))
    return comparisons


def dataset_tier(comparisons: Mapping[str, FileComparison]) -> str:
    """The most stringent class that held for every file (Table 1); T0 when nothing was written."""
    return loosest([c.tier for c in comparisons.values()])


def date_in_path(paths: Iterable[str], moments: Iterable[datetime]) -> list[str]:
    """The written paths that spell one of the run's dates or times in the schema's forms
    (paper 2.2, refusal vii). DRAFT forms."""
    stamps = {moment.astimezone(timezone.utc).strftime(form) for moment in moments for form in DATE_FORMS}
    return sorted(path for path in paths if any(stamp in path for stamp in stamps))
