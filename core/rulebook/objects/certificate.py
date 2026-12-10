"""rho, the certificate, and the step records inside its trace (paper 3.3.1 and Figure 3;
schema-v1/fields/certificate.json and step-record.json).

One field beyond the schema's list: `source_state`, which the paper's Figure 3 and section 2.3
carry and the schema's DRAFT-1 list omits; the paper wins before designation.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .. import constants
from ..hashing import is_hex64
from ..marks import exception_marks_in_order
from .receipt import Receipt
from ..seeds import NONCE_LENGTHS
from .validation import (
    hex_bytes,
    ValidationError,
    as_object,
    field_of,
    hex64,
    integer,
    is_hash_pair,
    is_int,
    listing,
    mapping,
    no_extra,
    no_floats,
    seed,
    text,
)

STEP_FIELDS = ("index", "script", "language", "completed", "exit", "start", "end", "duration_ms", "pre_state_root",
               "written_files", "capture_file_hash", "transcript_hash", "processes", "sampler", "delta_ms")
PROCESS_FIELDS = 7      # [pid, ppid, exe, H_exe, cmdline, first_seen, last_seen]
CERTIFICATE_FIELDS = (
    "protocol_version", "schema", "commitment", "commitment_hash", "environment_capsule", "capture_code",
    "final_manifest_root", "predecessor", "source_state", "closure", "exception_mark", "sensitivity_summary",
    "seed_sensitivity", "deposit_receipt", "nonce", "seed", "targets", "timeouts_ms", "trace", "outputs", "estimates",
    "dependency_audit", "reexecution_coverage", "oversize", "hook_records_hash", "spot_check",
)
AUDIT_FIELDS = ("external", "reached", "undeclared", "artifacts", "reseeds")
SENSITIVITY_FIELDS = ("schema", "state", "reason", "scope", "baseline_seed", "comparison_seed", "baseline_records",
                      "comparison_records", "paired_coefficients", "standardized_coefficients", "ambiguous_records",
                      "unpaired_records", "invalid_coefficients", "max_movement_in_baseline_se")


# ---- a step record (paper 3.2; step-record.json) --------------------------------------------------

def validate_step_record(m: object, where: str) -> None:
    m = as_object(m, where)
    no_extra(m, STEP_FIELDS, where)
    integer(m, "index", where)
    text(m, "script", where)
    text(m, "language", where)
    if not isinstance(field_of(m, "completed", where), bool):
        raise ValidationError(f"{where}: 'completed' is not true or false")
    integer(m, "exit", where, minimum=None)
    integer(m, "start", where)
    integer(m, "end", where)
    integer(m, "duration_ms", where)
    hex64(m, "pre_state_root", where)
    for item in listing(m, "written_files", where):
        if not (isinstance(item, list) and len(item) == 2 and isinstance(item[0], str) and is_hash_pair(item[1], nullable_members=True)):
            raise ValidationError(f"{where}: a written file is not [path, [before, after]]")
    hex64(m, "capture_file_hash", where, nullable=True)
    hex64(m, "transcript_hash", where)
    for process in listing(m, "processes", where):
        if not (isinstance(process, list) and len(process) == PROCESS_FIELDS):
            raise ValidationError(f"{where}: an observed process is not [pid, ppid, exe, H_exe, cmdline, first, last]")
    text(m, "sampler", where)
    integer(m, "delta_ms", where)


def written_files_as_mapping(record: Mapping[str, Any]) -> dict[str, tuple[str | None, str | None]]:
    return {path: (pair[0], pair[1]) for path, pair in record["written_files"]}


# ---- the certificate ---------------------------------------------------------------------------------

@dataclass(frozen=True)
class Certificate:
    mapping: Mapping[str, Any]

    @classmethod
    def from_mapping(cls, m: object) -> "Certificate":
        where = "the certificate"
        m = as_object(m, where)
        no_extra(m, CERTIFICATE_FIELDS, where)
        text(m, "protocol_version", where)
        hex64(m, "schema", where, nullable=True)
        _validate_commitment(m, where)
        mapping(m, "environment_capsule", where)
        _validate_capture_code(mapping(m, "capture_code", where), where)
        hex64(m, "final_manifest_root", where)
        hex64(m, "predecessor", where, nullable=True)
        mapping(m, "source_state", where, nullable=True)
        _validate_closure(mapping(m, "closure", where), where)
        _validate_exception_marks(listing(m, "exception_mark", where), where)
        _validate_sensitivity(mapping(m, "sensitivity_summary", where), f"{where}'s sensitivity summary", with_rows=False)
        _validate_sensitivity(mapping(m, "seed_sensitivity", where), f"{where}'s seed sensitivity", with_rows=True)
        Receipt.from_mapping(field_of(m, "deposit_receipt", where))
        hex_bytes(m, "nonce", where, lengths=NONCE_LENGTHS)
        seed(m, where)
        _validate_targets_and_timeouts(m, where)
        _validate_trace(mapping(m, "trace", where), where)
        _validate_outputs(mapping(m, "outputs", where), where)
        _validate_estimates(mapping(m, "estimates", where), where)
        _validate_audit(mapping(m, "dependency_audit", where), where)
        _validate_coverage(listing(m, "reexecution_coverage", where), where)
        if not all(isinstance(p, str) for p in listing(m, "oversize", where)):
            raise ValidationError(f"{where}: an oversize entry is not a path")
        if "hook_records_hash" in m:                       # absent in certificates written before 5 October 2026
            hex64(m, "hook_records_hash", where, nullable=True)
        if "spot_check" in m:                              # absent in certificates written before 13 October 2026
            _validate_spot_check(mapping(m, "spot_check", where, nullable=True), where)
        no_floats(m, where)
        return cls(dict(m))

    def __getitem__(self, key: str) -> Any:
        return self.mapping[key]

    @property
    def receipt(self) -> Receipt:
        return Receipt.from_mapping(self.mapping["deposit_receipt"])

    @property
    def steps(self) -> list[Mapping[str, Any]]:
        return list(self.mapping["trace"]["steps"])


def _validate_spot_check(record: Mapping[str, Any] | None, where: str) -> None:
    """The spot-check record (paper S3.2): null, or the samples of the item computations and the
    service recordings with their counts and the hashes of the stored results and responses."""
    if record is None:
        return
    inner = f"{where}'s spot-check record"
    no_extra(record, ("items", "services"), inner)
    for i, item in enumerate(listing(record, "items", inner)):
        w = f"{inner}, item computation {i}"
        item = as_object(item, w)
        no_extra(item, ("saved_file", "script", "item_field", "count", "sampled", "equal", "results_hash"), w)
        text(item, "saved_file", w)
        text(item, "script", w)
        text(item, "item_field", w)
        integer(item, "count", w)
        integer(item, "equal", w)
        if not all(isinstance(s, str) for s in listing(item, "sampled", w)):
            raise ValidationError(f"{w}: a sampled item identifier is not text")
        hex64(item, "results_hash", w)
    for i, service in enumerate(listing(record, "services", inner)):
        w = f"{inner}, service recording {i}"
        service = as_object(service, w)
        no_extra(service, ("recording", "count", "sampled", "equal", "unanswered", "skipped", "responses_hash"), w)
        text(service, "recording", w)
        integer(service, "count", w)
        integer(service, "equal", w)
        integer(service, "unanswered", w)
        if not isinstance(field_of(service, "skipped", w), bool):
            raise ValidationError(f"{w}: 'skipped' is not true or false")
        if not all(is_int(s) and s >= 0 for s in listing(service, "sampled", w)):
            raise ValidationError(f"{w}: a sampled index is not a non-negative integer")
        hex64(service, "responses_hash", w, nullable=True)


def _validate_commitment(m: Mapping[str, Any], where: str) -> None:
    x = listing(m, "commitment", where)
    if len(x) != 5 or not all(is_hex64(h) for h in x):
        raise ValidationError(f"{where}: the commitment is not five 64-character hashes")
    hex64(m, "commitment_hash", where)


def _validate_capture_code(capture: Mapping[str, Any], where: str) -> None:
    inner = f"{where}'s capture-code record"
    no_extra(capture, ("code_hash_pre", "touched", "added"), inner)
    hex64(capture, "code_hash_pre", inner)
    for path, pair in mapping(capture, "touched", inner).items():
        if not is_hash_pair(pair, nullable_members=False):
            raise ValidationError(f"{where}: the touched file {path!r} does not carry a before-and-after hash pair")
    if not all(isinstance(path, str) for path in listing(capture, "added", inner)):
        raise ValidationError(f"{where}: an added capture file is not a path")


def _validate_closure(closure: Mapping[str, Any], where: str) -> None:
    inner = f"{where}'s closure record"
    no_extra(closure, ("report_hash", "tier"), inner)
    hex64(closure, "report_hash", inner)
    text(closure, "tier", inner, choices=constants.TIERS)


def _validate_exception_marks(marks: list[Any], where: str) -> None:
    if any(mark not in constants.EXCEPTION_MARKS for mark in marks):
        raise ValidationError(f"{where}: an exception mark is not one of {list(constants.EXCEPTION_MARKS)}")
    if marks != exception_marks_in_order(marks):
        raise ValidationError(f"{where}: the exception marks are not in schema order")


def _validate_sensitivity(m: Mapping[str, Any], where: str, *, with_rows: bool) -> None:
    """The continuous two-seed diagnostic: its coverage fields, and the rows in the full record. A
    restricted deposit's certificate carries the summary alone and no rows: the per-estimate values
    stay with the restricted evidence (paper S3.5)."""
    allowed = SENSITIVITY_FIELDS + (("rows",) if with_rows else ())
    no_extra(m, allowed, where)
    for key in SENSITIVITY_FIELDS:
        field_of(m, key, where)
    if with_rows and "rows" in m:
        listing(m, "rows", where)


def _validate_targets_and_timeouts(m: Mapping[str, Any], where: str) -> None:
    if not all(isinstance(t, str) for t in listing(m, "targets", where)):
        raise ValidationError(f"{where}: a target is not a path")
    for path, ms in mapping(m, "timeouts_ms", where).items():
        if not is_int(ms) or ms < 0:
            raise ValidationError(f"{where}: the timeout of {path!r} is not a non-negative integer")


def _validate_trace(trace: Mapping[str, Any], where: str) -> None:
    inner = f"{where}'s trace"
    no_extra(trace, ("n", "root", "steps"), inner)
    n = integer(trace, "n", inner)
    hex64(trace, "root", inner)
    steps = listing(trace, "steps", inner)
    if len(steps) != n:
        raise ValidationError(f"{where}: the trace says n = {n} but carries {len(steps)} step records")
    for i, step in enumerate(steps):
        validate_step_record(step, f"{where}'s step record {i}")
        if step["index"] != i:
            raise ValidationError(f"{where}: step record {i} carries index {step['index']}")


def _validate_outputs(outputs: Mapping[str, Any], where: str) -> None:
    inner = f"{where}'s outputs"
    no_extra(outputs, ("normalized_hash", "files", "inventory"), inner)
    hex64(outputs, "normalized_hash", inner)
    for path, h in mapping(outputs, "files", inner).items():
        if not is_hex64(h):
            raise ValidationError(f"{where}: the output {path!r} does not carry a 64-character hash")
    for kind, count in mapping(outputs, "inventory", inner).items():
        if not is_int(count) or count < 0:
            raise ValidationError(f"{where}: the inventory count of {kind!r} is not a non-negative integer")


def _validate_estimates(estimates: Mapping[str, Any], where: str) -> None:
    inner = f"{where}'s estimates"
    no_extra(estimates, ("count", "hash"), inner)
    integer(estimates, "count", inner)
    hex64(estimates, "hash", inner)


def _validate_audit(audit: Mapping[str, Any], where: str) -> None:
    """external and reached: [locator, hash] pairs; artifacts: [path, digest or null]; reseeds:
    [path, line, form] (certificate.json dependency_audit)."""
    inner = f"{where}'s dependency audit"
    no_extra(audit, AUDIT_FIELDS, inner)
    for key in ("external", "reached"):
        for item in listing(audit, key, inner):
            if not (isinstance(item, list) and len(item) == 2 and isinstance(item[0], str) and is_hex64(item[1])):
                raise ValidationError(f"{inner}: an entry of {key!r} is not [locator, hash]")
    integer(audit, "undeclared", inner)
    for item in listing(audit, "artifacts", inner):
        if not (isinstance(item, list) and len(item) == 2 and isinstance(item[0], str) and (item[1] is None or isinstance(item[1], str))):
            raise ValidationError(f"{inner}: an artifact entry is not [path, registry digest or null]")
    for item in listing(audit, "reseeds", inner):
        if not (isinstance(item, list) and len(item) == 3 and isinstance(item[0], str) and is_int(item[1]) and isinstance(item[2], str)):
            raise ValidationError(f"{inner}: a reseed entry is not [path, line, form]")


def _validate_coverage(coverage: list[Any], where: str) -> None:
    if len(coverage) != 2 or not all(is_int(v) and v >= 0 for v in coverage) or coverage[0] > coverage[1]:
        raise ValidationError(f"{where}: re-execution coverage is not the integer pair (n_c, n) with n_c <= n")
