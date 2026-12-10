"""Finding 2's spot-check part (paper S3.2, S4.1): the certificate's spot-check record names, for
each declared item computation and for the service recording, the sample the rule draws from s,
and its counts recompute from the recomputed results and the fresh responses stored as blobs in
the evidence set. A sampled item that differs from the saved file fails the part: a difference
stops certification, so a certificate carrying one was not issued by the rule. A service's counts
are a disclosure, recomputed but never judged (paper S3.2).
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from .. import constants
from ..bundle import Bundle
from ..declarations import DeclarationError, held_paths
from ..hashing import spot_responses_digest, spot_results_digest
from ..report import Finding
from ..spot import Call, ItemComputation, SpotError, compare_item, item_computations, parse_recording, responses_equal, sample, saved_items, summary
from .context import SALT_NOT_IN_HAND, Context

CODE = "2.11"
TITLE = "The spot-check record names the samples drawn from s and its counts recompute from the stored results and responses"
MISSING = "missing:"        # a problem's prefix when a blob is not in hand: a missing piece, not a mismatch


def check_spot_record(finding: Finding, bundle: Bundle, ctx: Context) -> None:
    files = ctx.package_files
    if files is None:
        finding.unevaluated(CODE, TITLE, "the deposited files are not in hand")
        return
    try:
        declared = item_computations(files)
        recording = files.get(constants.SERVICE_RECORDING_PATH)
        calls = parse_recording(recording) if recording is not None else None
    except SpotError as exc:
        finding.failed(CODE, TITLE, f"the deposit's spot-check declaration cannot be read: {exc}")
        return
    record = bundle.certificate.spot_check
    if record is None:
        finding.check(not declared and calls is None, CODE, TITLE, "nothing declared for a spot-check",
                      "the deposit declares item computations or carries a service recording, but the certificate records no spot-check")
        return
    if ctx.restricted and ctx.salt is None:
        finding.unevaluated(CODE, TITLE, SALT_NOT_IN_HAND)
        return
    seed = bundle.certificate.seed
    problems = _item_problems(bundle, ctx.salt, seed, list(record.get("items") or []), declared, files)
    problems += _service_problems(bundle, ctx, seed, list(record.get("services") or []), calls, files)
    missing = [p.removeprefix(MISSING) for p in problems if p.startswith(MISSING)]
    mismatches = [p for p in problems if not p.startswith(MISSING)]
    if mismatches:
        finding.failed(CODE, TITLE, "; ".join(mismatches))
    elif missing:
        reason = bundle.withheld("the spot-check's stored results and responses")
        if reason:
            finding.unevaluated(CODE, TITLE, reason)
        else:
            finding.failed(CODE, TITLE, "; ".join(missing) + " (a missing piece, not a mismatch)")
    else:
        finding.passed(CODE, TITLE, summary(record))


# ---- the item computations -----------------------------------------------------------------------------

def _item_problems(bundle: Bundle, salt: bytes | None, seed: int, entries: Sequence[Mapping[str, Any]],
                   declared: Sequence[ItemComputation], files: Mapping[str, bytes]) -> list[str]:
    if len(entries) != len(declared):
        return [f"the record lists {len(entries)} item computation(s), the deposit declares {len(declared)}"]
    problems: list[str] = []
    for index, (entry, declaration) in enumerate(zip(entries, declared)):
        where = f"item computation {index} ({declaration.script})"
        named = (entry.get("saved_file"), entry.get("script"), entry.get("item_field"))
        if named != (declaration.saved_file, declaration.script, declaration.item_field):
            problems.append(f"{where}: the record names {named}, the deposit declares "
                            f"{(declaration.saved_file, declaration.script, declaration.item_field)}")
            continue
        try:
            rows = saved_items(files[declaration.saved_file], declaration.saved_file, declaration.item_field)
        except (SpotError, UnicodeDecodeError, ValueError) as exc:
            problems.append(f"{where}: the saved file cannot be read: {exc}")
            continue
        drawn = sample(len(rows), seed)
        expected = [str(rows[i][declaration.item_field]) for i in drawn]
        if entry.get("count") != len(rows):
            problems.append(f"{where}: the record counts {entry.get('count')} items, the saved file holds {len(rows)}")
        if list(entry.get("sampled") or []) != expected:
            problems.append(f"{where}: the record's sample is not the one drawn from s")
            continue
        results = _blob_lines(bundle, entry.get("results_hash"), lambda data, i=index: spot_results_digest(i, data, salt),
                              f"{where}: the recomputed results", problems)
        if results is None:
            continue
        if len(results) != len(drawn):
            problems.append(f"{where}: {len(results)} stored result(s) for {len(drawn)} sampled item(s)")
            continue
        differing = [expected[k] for k, i in enumerate(drawn) if not isinstance(results[k], dict) or compare_item(rows[i], results[k])]
        equal = len(drawn) - len(differing)
        if entry.get("equal") != equal:
            problems.append(f"{where}: the record says {entry.get('equal')} equal, the stored results give {equal}")
        if differing:
            problems.append(f"{where}: {len(differing)} sampled item(s) differ from the saved file ({', '.join(differing[:3])}), "
                            "which stops certification")
    return problems


def _blob_lines(bundle: Bundle, digest: Any, name_of: Callable[[bytes], str], what: str, problems: list[str]) -> list[Any] | None:
    """The JSON lines of the blob named `digest`, once it hashes to its name; None with the problem noted."""
    if not isinstance(digest, str) or not bundle.blobs.has(digest):
        problems.append(f"{MISSING}{what} are not in hand")
        return None
    data = bundle.blobs.read(digest)
    if name_of(data) != digest:
        problems.append(f"{what} do not hash to their recorded name")
        return None
    try:
        return [json.loads(line) for line in data.decode("utf-8").splitlines() if line.strip()]
    except (ValueError, UnicodeDecodeError) as exc:
        problems.append(f"{what} are not JSON lines: {exc}")
        return None


# ---- the service recording -----------------------------------------------------------------------------

def _service_problems(bundle: Bundle, ctx: Context, seed: int, entries: Sequence[Mapping[str, Any]], calls: list[Call] | None,
                      files: Mapping[str, bytes]) -> list[str]:
    if calls is None:
        return [f"the record lists {len(entries)} service recording(s), the deposit carries none"] if entries else []
    if len(entries) != 1:
        return [f"the record lists {len(entries)} service recording(s) for the deposit's one"]
    entry, where = entries[0], "the service recording"
    problems: list[str] = []
    drawn = sample(len(calls), seed)
    if entry.get("recording") != constants.SERVICE_RECORDING_PATH:
        problems.append(f"{where}: the record names {entry.get('recording')!r}")
    if entry.get("count") != len(calls):
        problems.append(f"{where}: the record counts {entry.get('count')} requests, the recording holds {len(calls)}")
    if list(entry.get("sampled") or []) != drawn:
        problems.append(f"{where}: the record's sample is not the one drawn from s")
        return problems
    if entry.get("skipped"):
        if not (ctx.restricted or _declares_held(files)):
            problems.append(f"{where}: the live requests were skipped, but the deposit is neither restricted nor declares held files")
        if entry.get("responses_hash") is not None or entry.get("equal") or entry.get("unanswered"):
            problems.append(f"{where}: skipped, yet the record carries responses or counts")
        return problems
    lines = _blob_lines(bundle, entry.get("responses_hash"), lambda data: spot_responses_digest(0, data, ctx.salt),
                        f"{where}: the fresh responses", problems)
    if lines is None:
        return problems
    if [line.get("index") if isinstance(line, Mapping) else None for line in lines] != drawn:
        problems.append(f"{where}: the stored responses do not follow the sample")
        return problems
    equal = unanswered = 0
    for line, i in zip(lines, drawn):
        if not line.get("answered"):
            unanswered += 1
            continue
        try:
            body = base64.b64decode(line.get("body_b64") or "")
        except ValueError:
            body = b""
        equal += int(line.get("status") == calls[i].status and responses_equal(calls[i], body))
    if (entry.get("equal"), entry.get("unanswered")) != (equal, unanswered):
        problems.append(f"{where}: the record says {entry.get('equal')} equal and {entry.get('unanswered')} unanswered, "
                        f"the stored responses give {equal} and {unanswered}")
    return problems


def _declares_held(files: Mapping[str, bytes]) -> bool:
    try:
        return bool(held_paths(files))
    except DeclarationError:
        return False
