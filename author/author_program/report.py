"""The closure report (paper 2.2; schema-v1/fields/closure-report.json): what the two closure
runs measured, written by closing, deposited beside P*, and hashed into the receipt.

Encoded with enc, so the same measurements always give the same bytes and the same hash.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from rulebook.enc import enc

from rulebook.grading import FileComparison


def closure_report(*, package_hash: str, s0: int, attempts: int, comparisons: Mapping[str, FileComparison], tier: str,
                   values: Sequence[Sequence[Mapping[str, Any]]], date_in_path: Sequence[str]) -> bytes:
    """The report's bytes: H(P*), s0, the pairs attempted, the per-file measurements, the tier,
    both runs' captured values, and the paths that spelled a date."""
    report = {
        "package_hash": package_hash,
        "s0": s0,
        "attempts": attempts,
        "files": {path: comparison.to_mapping() for path, comparison in comparisons.items()},
        "tier": tier,
        "values": [list(run) for run in values],
        "date_in_path": list(date_in_path),
    }
    return enc(report)
