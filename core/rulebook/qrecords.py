"""The Q records (schema q-record.json): one JSON object per line, numbers as hexadecimal
floating-point text; the parser the author's program and the checker share; and the redaction of
a restricted deposit's published Q (paper S3.5, S9): each withheld value replaced by its salted
hash, the rest of the record kept, so a reader with the full Q can check the published one.

A redactable value is a coefficient, a standard error or the sample size, named
`coefficients/<name>`, `standard_errors/<name>` or `sample_size` (the names are ours, DRAFT).
"""

from __future__ import annotations

import json
from collections.abc import Callable, Collection, Iterable, Mapping
from typing import Any

from .enc import enc
from .hashing import is_redacted, redacted_value

SAMPLE_SIZE = "sample_size"
VALUE_GROUPS = ("coefficients", "standard_errors")


def parse_lines(data: bytes, where: str = "", shape: Callable[[Mapping[str, Any]], str | None] | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    """Every record of a Q file in order, and the problems met: a line that is not a JSON object,
    one carrying a genuine floating-point number (captured numbers are hexadecimal text), or one
    the optional `shape` check names a problem with."""
    records: list[dict[str, Any]] = []
    problems: list[str] = []
    # A byte that is not UTF-8 is replaced, not refused: the author's program and the checker read
    # the capture files by this same reading, so neither can accept what the other refuses.
    for number, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line, parse_float=_refuse_float)
        except (json.JSONDecodeError, ValueError) as exc:
            problems.append(f"{where}line {number}: {exc}")
            continue
        if not isinstance(record, dict):
            problems.append(f"{where}line {number}: not a JSON object")
            continue
        problem = shape(record) if shape is not None else None
        if problem is not None:
            problems.append(f"{where}line {number}: {problem}")
            continue
        records.append(record)
    return records, problems


def _refuse_float(text: str) -> float:
    raise ValueError(f"a floating-point number {text!r}; captured numbers are hexadecimal floating-point strings")


def q_bytes(records: Iterable[Mapping[str, Any]]) -> bytes:
    """The Q sequence: enc(record) and a newline per record (hashing.md "Q sequence")."""
    return b"".join(enc(record) + b"\n" for record in records)


# ---- redaction --------------------------------------------------------------------------------------------

def redactable_fields(record: Mapping[str, Any]) -> list[str]:
    """The names of the values of one record a disclosure review may withhold, in a fixed order."""
    fields: list[str] = []
    for group in VALUE_GROUPS:
        values = record.get(group)
        if isinstance(values, Mapping):
            fields.extend(f"{group}/{name}" for name in sorted(values))
    if record.get(SAMPLE_SIZE) is not None:
        fields.append(SAMPLE_SIZE)
    return fields


def redact(record: Mapping[str, Any], fields: Collection[str], salt_file: bytes) -> dict[str, Any]:
    """The record as the published Q carries it: each named value replaced by its hiding commitment."""
    unknown = sorted(set(fields) - set(redactable_fields(record)))
    if unknown:
        raise ValueError(f"the record has no value named {unknown[0]!r}; it has {redactable_fields(record)}")
    published: dict[str, Any] = json.loads(json.dumps(record))
    for field in fields:
        group, _, name = field.partition("/")
        if group == SAMPLE_SIZE:
            published[SAMPLE_SIZE] = redacted_value(salt_file, record["script"], record["position"], field, str(record[SAMPLE_SIZE]))
        else:
            published[group][name] = redacted_value(salt_file, record["script"], record["position"], field, str(record[group][name]))
    return published


def withheld_fields(published: Mapping[str, Any]) -> list[str]:
    """The names of the values a published record withholds."""
    withheld: list[str] = []
    for group in VALUE_GROUPS:
        values = published.get(group)
        if isinstance(values, Mapping):
            withheld.extend(f"{group}/{name}" for name in sorted(values) if is_redacted(values[name]))
    if is_redacted(published.get(SAMPLE_SIZE)):
        withheld.append(SAMPLE_SIZE)
    return withheld


def redaction_problems(full: list[Mapping[str, Any]], published: list[Mapping[str, Any]], salt_file: bytes | None) -> list[str]:
    """Why a published Q is not the certified Q or a redaction of it: a different count, a record
    that differs beyond its withheld values, or a withheld value whose hash is not the full value's.
    Without the salt file a withheld value cannot be checked."""
    if len(full) != len(published):
        return [f"the published Q has {len(published)} records, the certified Q {len(full)}"]
    problems: list[str] = []
    for number, (record, shown) in enumerate(zip(full, published), 1):
        withheld = withheld_fields(shown)
        if not withheld:
            if dict(shown) != dict(record):
                problems.append(f"record {number} differs from the certified record")
            continue
        if salt_file is None:
            problems.append(f"record {number} withholds {len(withheld)} value(s), which cannot be checked without the salt file")
            continue
        if redact(record, withheld, salt_file) != dict(shown):
            problems.append(f"record {number} differs from the certified record beyond its {len(withheld)} withheld value(s)")
    return problems
