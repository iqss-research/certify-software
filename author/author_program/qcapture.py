"""The result capture Q of a run (paper 3.2; q-record.json; hashing.md "Q sequence"): the
records of the per-step capture files in step order, the sequence enc(record) + newline per
record, its count and its hash, salted for a restricted deposit (paper S3.5)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from rulebook.hashing import estimates_digest
from rulebook.qrecords import parse_lines, q_bytes

from .steps import RunOutcome

RECORD_FIELDS = ("step", "position", "script", "line", "command", "dependent_variable", "coefficients", "standard_errors", "sample_size",
                 "author_emitted")


class CaptureError(ValueError):
    """A capture file whose lines are not Q records."""


@dataclass
class Capture:
    records: list[dict[str, Any]] = field(default_factory=list)
    salt: bytes | None = None                # a restricted deposit's R: H(Q) is salted under the standalone Q's name

    @property
    def sequence(self) -> bytes:
        return q_bytes(self.records)

    @property
    def count(self) -> int:
        return len(self.records)

    @property
    def hash(self) -> str:
        return estimates_digest(self.sequence, self.salt)


def capture_of(outcome: RunOutcome, salt: bytes | None = None) -> Capture:
    capture = Capture(salt=salt)
    for step in outcome.steps:
        digest = step["capture_file_hash"]
        if digest is None:
            continue
        capture.records.extend(parse_capture_file(step["index"], outcome.blobs[digest]))
    return capture


def parse_capture_file(step_index: int, data: bytes) -> list[dict[str, Any]]:
    """One JSON object per line, carrying exactly the record's fields and no floating-point number
    (the rule book's reader, which the checker uses too)."""
    records, problems = parse_lines(data, f"step {step_index}, capture record ", _record_shape)
    if problems:
        raise CaptureError(problems[0])
    return records


def _record_shape(record: dict[str, Any]) -> str | None:
    return None if set(record) == set(RECORD_FIELDS) else "not a Q record"
