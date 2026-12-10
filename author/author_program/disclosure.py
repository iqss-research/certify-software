"""The author's disclosure review of a restricted deposit's estimates (paper S3.5): every captured
estimate, including ones the article never reports, is a candidate for release in the standalone
Q, so `certify estimates` lists them all, numbered, and `certify submit` publishes nothing until
the author has said what to release: everything, everything but named values (replaced by their
hiding commitments, paper S9), or nothing."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from rulebook.qrecords import q_bytes, redact, redactable_fields
from rulebook.tiers import parse_number

ALL = "*"
Withholding = dict[int, list[str] | str]       # record number (from 1) -> the fields to withhold, or ALL


class DisclosureError(Exception):
    """A withholding that names no record or value of this run."""


def listing(records: Sequence[Mapping[str, Any]]) -> str:
    """The numbered list the author reviews: one block per record, its values spelled as decimals."""
    if not records:
        return "No estimates were captured in the certified run."
    lines = []
    for number, record in enumerate(records, 1):
        lines.append(f"{number}. step {record['step']}, {record['script']} line {record['line']}: {record['command']} of "
                     f"{record['dependent_variable']}, sample_size = {record['sample_size']}")
        errors = record.get("standard_errors") or {}
        for name in sorted(record.get("coefficients") or {}):
            value = f"     coefficients/{name} = {_decimal(record['coefficients'][name])}"
            if name in errors:
                value += f"    standard_errors/{name} = {_decimal(errors[name])}"
            lines.append(value)
    return "\n".join(lines)


def parse_withholding(specs: Sequence[str], count: int) -> Withholding:
    """`N` withholds every value of record N; `N:field` one value (a field named as the list
    spells it, such as coefficients/age); a number outside 1..count is refused."""
    withholding: Withholding = {}
    for spec in specs:
        number_text, _, field = spec.partition(":")
        if not number_text.isdigit() or not 1 <= int(number_text) <= count:
            raise DisclosureError(f"--withhold {spec!r}: the record number must be between 1 and {count}, as `certify estimates` lists them")
        number = int(number_text)
        if not field:
            withholding[number] = ALL
        elif withholding.get(number) != ALL:
            withholding.setdefault(number, []).append(field)      # type: ignore[union-attr]
    return withholding


def published_estimates(records: Sequence[Mapping[str, Any]], withholding: Withholding, salt: bytes) -> bytes:
    """The standalone Q (nothing withheld) or the redacted Q, as the archive publishes it beside the certificate."""
    published = []
    for number, record in enumerate(records, 1):
        fields = withholding.get(number)
        try:
            if fields is None:
                published.append(dict(record))
            elif fields == ALL:
                published.append(redact(record, redactable_fields(record), salt))
            else:
                published.append(redact(record, fields, salt))
        except ValueError as exc:
            raise DisclosureError(f"--withhold {number}: {exc}") from exc
    return q_bytes(published)


def withheld_count(withholding: Withholding, records: Sequence[Mapping[str, Any]]) -> int:
    return sum(len(redactable_fields(records[number - 1])) if fields == ALL else len(fields) for number, fields in withholding.items())


def _decimal(value: object) -> str:
    try:
        number = parse_number(value)
    except (ValueError, TypeError):
        return str(value)
    return f"{number:.6g}" if number is not None else str(value)
