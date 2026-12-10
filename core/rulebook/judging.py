"""The comparison rules of the re-execution check (paper S4.2, "the run and its comparison"):
what a re-run of one step is judged on, and how each piece is judged at the tier.

The exit and the seed banner; the write-set, deletions included; each written file by identity,
by the closing comparison at the tier, or by hash alone when its bytes were never stored; the
capture records by position at the tier. At T2 the closure report is the disclosure: outputs and
records the closure pair agreed on are judged at T1-reported (parsed) or by normalized hash,
those it disagreed on are reported against the disclosure with no verdict. The re-run under the
closure seed is judged against the report's first run. The states and reason codes are DRAFT
spellings for the schema (docs/design/reexecution-check-v1.md, section 4).
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from typing import Any

from . import constants
from .bundle import Bundle, StepView
from .classify import is_runtime_cache
from .closure_report import tier_of_entry
from .coverage import BlobReader
from .grading import compare_file
from .spellings import CURRENT, Spellings
from .hashing import file_digest, sha256_hex, short_digest
from .launch import Launched
from .normalization import normalize
from .numbers import is_parsed
from .qrecords import VALUE_GROUPS, parse_lines
from .report import AGAINST_DISCLOSURE, FAILED, REPLICATED, UNEVALUATED, Judgement
from .scratch import manifest_difference
from .tiers import T1_REPORTED_TOLERANCE, T1_TOLERANCE, TIER_ORDER, parse_number, relative_difference, reported_difference

IDENTITY_TIERS = ("T0", "T0-meta")
AGREED_RECORDS_AT = "T1-reported"          # at T2, a record the closure pair agreed on is judged here (paper S4.2)
STRUCTURAL_FIELDS = ("step", "position", "script", "line", "command", "dependent_variable", "sample_size", "author_emitted")
TRANSCRIPT_TAIL = 300
UNDER_S0 = "under s0: "                    # the subject prefix of the closure-seed re-run's judgements


# ---- the comparison --------------------------------------------------------------------------------------------

def judge_step(step: StepView, index: int, pre_state: Mapping[str, str], after: Mapping[str, str], fresh: Mapping[str, bytes],
               launched: Launched, bundle: Bundle, checked: Checked, hash_precondition: Sequence[str] = (),
               left_out: Collection[str] = ()) -> list[Judgement]:
    """Every judgement the re-run of one step earns (paper S4.2, "the run and its comparison"):
    the exit, the seed banner, the write-set, each written file at the tier, the records. A re-run
    that stopped on a held entry left out of the rebuilt tree (`left_out`: held bytes not in hand)
    is not evaluated rather than failed: the step needs what the reader lacks (2026-10-22)."""
    if launched.exit_code != 0:
        how = "was stopped at its cap" if launched.timed_out else f"exited with status {launched.exit_code}"
        wanted = _held_entry_named(launched.transcript, left_out)
        if wanted is not None:
            return [Judgement("step", UNEVALUATED, "held_bytes", f"the re-run {how} on a held entry whose bytes are not in hand ({wanted}); "
                                                                   f"the step cannot be judged without them{_tail(launched.transcript)}")]
        return [Judgement("step", FAILED, "exit", f"the re-run {how}{_tail(launched.transcript)}")]
    judgements = []
    expected = bundle.profile.expected_banner(bundle.certificate.seed, index)
    if expected not in launched.transcript.decode("utf-8", errors="replace"):
        judgements.append(Judgement("step", FAILED, "seed", "the re-run's transcript lacks the seed banner for s_i (DRAFT: the loading line prints it once)"))
    capture_path = constants.CAPTURE_FILE_PATTERN.format(i=index)
    written = {p: h for p, h in manifest_difference(pre_state, after).items() if not is_runtime_cache(p)}
    judgements.append(judge_write_set(step.written_files, written))
    for path, (_before, recorded_hash) in sorted(step.written_files.items()):
        if recorded_hash is None or path == capture_path or path not in fresh:
            continue        # deletions and absences are the write-set's business; the records are judged below
        judgements.append(judge_file(path, recorded_hash, fresh[path], bundle.blobs, checked.salt, checked.tier or "T0", checked.closure_report,
                                     hash_precondition, checked.spellings))
    if capture_path in step.written_files or capture_path in fresh:
        stored = bundle.blobs.read(step.capture_file_hash) if step.capture_file_hash and bundle.blobs.has(step.capture_file_hash) else b""
        judgements.append(judge_records(stored, fresh.get(capture_path, b""), checked.tier or "T0", checked.closure_report, index))
    return judgements


def _held_entry_named(transcript: bytes, left_out: Collection[str]) -> str | None:
    """The left-out held entry the transcript names, or the dependency root when it names only that; None otherwise."""
    if not left_out:
        return None
    text = transcript.decode("utf-8", errors="replace")
    for path in left_out:
        if path.rstrip("/") in text:
            return path
    return constants.DEPENDENCY_ROOT if constants.DEPENDENCY_ROOT in text else None


def _tail(transcript: bytes) -> str:
    """What the re-run said last, for the reader of a failed step: the transcript's final characters, on one line."""
    text = transcript.decode("utf-8", errors="replace").rstrip()
    if not text:
        return ""
    cut = len(text) > TRANSCRIPT_TAIL
    return "; the transcript ends: " + ("…" if cut else "") + text[-TRANSCRIPT_TAIL:].replace("\n", " | ")


def judge_write_set(recorded: Mapping[str, tuple[str | None, str | None]], written: Mapping[str, tuple[str | None, str | None]]) -> Judgement:
    """The set of paths the re-run wrote must equal the recorded write-set, deletions included."""
    not_as_recorded = sorted(p for p, (_b, after) in recorded.items() if p not in written or (after is None) != (written[p][1] is None))
    unexpected = sorted(p for p in written if p not in recorded)
    if not_as_recorded or unexpected:
        return Judgement("write-set", FAILED, "write_set",
                         f"recorded but not written as recorded: {not_as_recorded[:5]}; written but not recorded: {unexpected[:5]}")
    return Judgement("write-set", REPLICATED, detail=f"{len(recorded)} paths as recorded")


def judge_file(path: str, recorded_hash: str, data: bytes, blobs: BlobReader, salt: bytes | None, tier: str,
               disclosure: Mapping[str, Any] | None = None, hash_precondition: Sequence[str] = (), spellings: Spellings = CURRENT) -> Judgement:
    """One written file against the record at the tier: identity passes anywhere; a stored file is
    compared by the closing rule; a file kept as a hash alone passes only by identity. At T2 the
    closure report's entry for the file decides whether it is judged or reported against the disclosure.
    A file the schema does not parse is compared by hash, which also needs the runtime's exact build
    and the add-on libraries' versions (paper S4.2): `hash_precondition` lists what differs, and such a
    file is then unevaluated rather than judged."""
    if file_digest(path, data, salt) == recorded_hash:
        return Judgement(path, REPLICATED, detail="byte-identical")
    if hash_precondition and not is_parsed(path):
        return Judgement(path, UNEVALUATED, "addon_mismatch", "compared by hash, which differs, and the environment differs in what such a "
                         "comparison needs: " + "; ".join(hash_precondition))
    if tier == "T2":
        return _judge_file_at_t2(path, recorded_hash, data, blobs, disclosure, spellings)
    if not blobs.has(recorded_hash):
        if tier == "T0":
            return Judgement(path, FAILED, "oversize_t0", "kept by hash alone (above the archive's blob ceiling): the hash differs, and at T0 only identity passes")
        return Judgement(path, UNEVALUATED, "oversize", "kept by hash alone (above the archive's blob ceiling): the hash differs, and the bytes a looser tier would need were never stored")
    comparison = compare_file(path, blobs.read(recorded_hash), data, spellings)
    if TIER_ORDER[comparison.tier] <= TIER_ORDER[tier]:
        return Judgement(path, REPLICATED, detail=f"{comparison.tier} against the stored file")
    gap = f"; largest relative gap {comparison.gaps.relative.value:.3g}" if comparison.gaps is not None else ""
    return Judgement(path, FAILED, "output", f"{comparison.tier} against the stored file, the certificate's tier is {tier}{gap}")


def _judge_file_at_t2(path: str, recorded_hash: str, data: bytes, blobs: BlobReader, disclosure: Mapping[str, Any] | None,
                      spellings: Spellings = CURRENT) -> Judgement:
    """At T2 (paper S4.2): an output the closure pair agreed on is judged at T1-reported where the
    schema parses it and by normalized hash otherwise; for one the pair disagreed on, the fresh
    measurement is reported beside the disclosed one, with no verdict."""
    entry = _disclosure_entry(disclosure, path)
    if entry is None:
        return Judgement(path, UNEVALUATED, "not_in_disclosure", "the closure pair wrote no such file, so there is no disclosure to judge it against")
    if not blobs.has(recorded_hash):
        return Judgement(path, UNEVALUATED, "oversize", "kept by hash alone (above the archive's blob ceiling): the hash differs, and the bytes T1-reported would need were never stored")
    comparison = compare_file(path, blobs.read(recorded_hash), data, spellings)
    try:
        disclosed = tier_of_entry(entry)
    except ValueError:
        return Judgement(path, UNEVALUATED, "not_in_disclosure", "the closure report's entry for the file cannot be read")
    if disclosed == "T2":
        return Judgement(path, AGAINST_DISCLOSURE, "", _fresh_beside_disclosed(comparison, entry))
    agreed_at = AGREED_RECORDS_AT if is_parsed(path) else "T0-meta"
    words = f"{comparison.tier} against the stored file; the closure pair agreed on it, so it is judged at {agreed_at}"
    if TIER_ORDER[comparison.tier] <= TIER_ORDER[agreed_at]:
        return Judgement(path, REPLICATED, detail=words)
    return Judgement(path, FAILED, "output", words)


def _disclosure_entry(disclosure: Mapping[str, Any] | None, path: str) -> Mapping[str, Any] | None:
    files = (disclosure or {}).get("files")
    entry = files.get(path) if isinstance(files, Mapping) else None
    return entry if isinstance(entry, Mapping) else None


def _fresh_beside_disclosed(comparison: Any, entry: Mapping[str, Any]) -> str:
    if comparison.gaps is not None and entry.get("relative_gap") is not None and entry.get("reported_gap") is not None:
        try:
            relative, reported = parse_number(entry["relative_gap"]), parse_number(entry["reported_gap"])
        except ValueError:
            relative = reported = None
        if relative is not None and reported is not None:
            return (f"fresh relative gap {comparison.gaps.relative.value:.3g} beside the disclosed {relative:.3g}; "
                    f"fresh reported gap {comparison.gaps.reported.value:.3g} beside the disclosed {reported:.3g}")
    raw = list(entry.get("raw_hashes") or ["", ""])
    return f"fresh hash {short_digest(comparison.raw_hashes[1])} beside the disclosed {short_digest(raw[0])} and {short_digest(raw[1])}"


def _closure_records(disclosure: Mapping[str, Any] | None, index: int) -> tuple[list[Mapping[str, Any]], list[Mapping[str, Any]]] | None:
    """The two closure runs' records of step `index`, each in position order, or None when the report does not carry them."""
    values = (disclosure or {}).get("values")
    if not isinstance(values, list) or len(values) != 2 or not all(isinstance(run, list) for run in values):
        return None
    runs = []
    for run in values:
        records = [r for r in run if isinstance(r, Mapping) and r.get("step") == index]
        runs.append(sorted(records, key=lambda r: r.get("position", 0) if isinstance(r.get("position", 0), int) else 0))
    return runs[0], runs[1]


def _judge_records_at_t2(recorded: list[Mapping[str, Any]], rerun: list[Mapping[str, Any]], disclosure: Mapping[str, Any] | None,
                         index: int | None) -> Judgement:
    runs = _closure_records(disclosure, index) if index is not None else None
    if runs is None or len(runs[0]) != len(recorded) or len(runs[1]) != len(recorded):
        return Judgement("records", UNEVALUATED, "not_in_disclosure",
                         "the closure runs' records for this step do not pair with the certified run's, so there is no disclosure to judge them against")
    against: list[str] = []
    for position, (a, b, first, second) in enumerate(zip(recorded, rerun, runs[0], runs[1])):
        problem = record_difference(a, b, AGREED_RECORDS_AT)
        if problem is None:
            continue
        if record_difference(first, second, AGREED_RECORDS_AT) is None:
            return Judgement("records", FAILED, "record", f"record {position}: {problem}; the closure pair agreed on it, so it is judged at {AGREED_RECORDS_AT}")
        against.append(f"record {position}: {problem}; the closure pair disclosed a difference there")
    if against:
        return Judgement("records", AGAINST_DISCLOSURE, "", "; ".join(against[:3]))
    return Judgement("records", REPLICATED, detail=f"{len(recorded)} records within {AGREED_RECORDS_AT}, as the closure pair agreed")


def judge_records(stored: bytes, fresh: bytes, tier: str, disclosure: Mapping[str, Any] | None = None, index: int | None = None) -> Judgement:
    """The step's capture records against Q's, matched by position: a differing count fails, a
    record differing at the tier fails; at T0 and T0-meta only byte identity passes; at T2 the
    closure report's two runs say which records are judged and which are reported against the disclosure."""
    if tier in IDENTITY_TIERS:
        if stored == fresh:
            return Judgement("records", REPLICATED, detail="the capture file is byte-identical")
        return Judgement("records", FAILED, "record", "the capture file differs; at T0 only byte identity passes")
    recorded, problems = parse_lines(stored, "stored capture record ")
    rerun, more = parse_lines(fresh, "fresh capture record ")
    if problems or more:
        return Judgement("records", FAILED, "record", "; ".join((problems + more)[:3]))
    if len(recorded) != len(rerun):
        return Judgement("records", FAILED, "record_count", f"{len(rerun)} records captured, {len(recorded)} recorded")
    if tier == "T2":
        return _judge_records_at_t2(recorded, rerun, disclosure, index)
    for position, (a, b) in enumerate(zip(recorded, rerun)):
        problem = record_difference(a, b, tier)
        if problem is not None:
            return Judgement("records", FAILED, "record", f"record {position}: {problem}")
    return Judgement("records", REPLICATED, detail=f"{len(recorded)} records within {tier}")


def record_difference(recorded: Mapping[str, Any], fresh: Mapping[str, Any], tier: str) -> str | None:
    """How a fresh record differs from the recorded one, or None: the structural fields must be
    equal, every coefficient and standard error within the tier."""
    for name in STRUCTURAL_FIELDS:
        if recorded.get(name) != fresh.get(name):
            return f"{name} {fresh.get(name)!r} against {recorded.get(name)!r}"
    for group in VALUE_GROUPS:
        problem = _values_difference(group, recorded.get(group), fresh.get(group), tier)
        if problem is not None:
            return problem
    return None


def _values_difference(group: str, recorded: Any, fresh: Any, tier: str) -> str | None:
    if isinstance(recorded, Mapping) and isinstance(fresh, Mapping):
        if sorted(recorded) != sorted(fresh):
            return f"{group} named {sorted(fresh)} against {sorted(recorded)}"
        pairs = [(name, recorded[name], fresh[name]) for name in sorted(recorded)]
    elif isinstance(recorded, list) and isinstance(fresh, list):
        if len(recorded) != len(fresh):
            return f"{group}: {len(fresh)} values against {len(recorded)}"
        pairs = [(str(i), x, y) for i, (x, y) in enumerate(zip(recorded, fresh))]
    else:
        return None if recorded == fresh else f"{group} {fresh!r} against {recorded!r}"
    for name, x, y in pairs:
        try:
            a, b = parse_number(x), parse_number(y)
        except ValueError as exc:
            return f"{group}/{name}: {exc}"
        if not pair_within_tier(a, b, tier):
            return f"{group}/{name}: {y} against {x} is beyond {tier}"
    return None


def pair_within_tier(a: float | None, b: float | None, tier: str) -> bool:
    """Whether a pair of numbers holds at the tier (paper Table S1): T1 within one part in a
    billion, T1-reported within half a unit of the fourth significant figure, T0 identity."""
    relative, reported = relative_difference(a, b), reported_difference(a, b)
    if tier == "T1":
        return relative <= T1_TOLERANCE and reported <= T1_REPORTED_TOLERANCE
    if tier == "T1-reported":
        return reported <= T1_REPORTED_TOLERANCE
    return relative == 0.0




# ---- the re-run under the closure seed -----------------------------------------------------------------------

def judge_closure_seed(index: int, fresh: Mapping[str, bytes], report: Mapping[str, Any], later_writes: set[str], tier: str,
                       spellings: Spellings = CURRENT) -> list[Judgement]:
    """The drawn step re-run under the step seed derived from s0, against the closure report's
    first run (paper S4.2): its records by position at the tier; its files by the report's
    hashes, raw then normalized; a file a later step rewrote is unevaluated, since the report
    holds its value at the end of the run; and where the report holds only hashes, a difference
    within a numeric tier cannot be told from one beyond it."""
    judgements: list[Judgement] = []
    capture_path = constants.CAPTURE_FILE_PATTERN.format(i=index)
    runs = _closure_records(report, index)
    if runs is None:
        judgements.append(Judgement(UNDER_S0 + "records", UNEVALUATED, "not_in_disclosure", "the report carries no records of its first run for this step"))
    else:
        rerun, problems = parse_lines(fresh.get(capture_path, b""), "fresh capture record ")
        if problems:
            judgements.append(Judgement(UNDER_S0 + "records", FAILED, "closure_record", "; ".join(problems[:3])))
        elif len(rerun) != len(runs[0]):
            judgements.append(Judgement(UNDER_S0 + "records", FAILED, "closure_record_count", f"{len(rerun)} records captured, {len(runs[0])} in the report's first run"))
        else:
            judgements.append(_closure_records_judgement(runs[0], rerun, tier))
    files = report.get("files") if isinstance(report.get("files"), Mapping) else {}
    for path in sorted(p for p in fresh if p != capture_path):
        judgements.append(_closure_file_judgement(path, fresh[path], files.get(path), path in later_writes, tier, spellings))
    return judgements


def _closure_records_judgement(first: list[Mapping[str, Any]], rerun: list[Mapping[str, Any]], tier: str) -> Judgement:
    for position, (a, b) in enumerate(zip(first, rerun)):
        problem = record_difference(a, b, tier)
        if problem is not None:
            return Judgement(UNDER_S0 + "records", FAILED, "closure_record", f"record {position}: {problem}; the closure report is not a run of these files")
    return Judgement(UNDER_S0 + "records", REPLICATED, detail=f"{len(first)} records within {tier} of the report's first run")


def _closure_file_judgement(path: str, data: bytes, entry: Mapping[str, Any] | None, rewritten_later: bool, tier: str,
                            spellings: Spellings = CURRENT) -> Judgement:
    subject = UNDER_S0 + path
    if not isinstance(entry, Mapping):
        return Judgement(subject, UNEVALUATED, "not_in_disclosure", "the closure pair wrote no such file")
    raw, normalized = list(entry.get("raw_hashes") or []), list(entry.get("normalized_hashes") or [])
    if raw and sha256_hex(data) == raw[0]:
        return Judgement(subject, REPLICATED, detail="byte-identical to the report's first run")
    if normalized and sha256_hex(normalize(path, data, spellings)) == normalized[0]:
        return Judgement(subject, REPLICATED, detail="identical to the report's first run after normalization")
    if rewritten_later:
        return Judgement(subject, UNEVALUATED, "rewritten_later", "a later step rewrote the file, and the report holds its value at the end of the run")
    if tier in IDENTITY_TIERS:
        return Judgement(subject, FAILED, "closure_output", f"the file differs from the report's first run at {tier}; the closure report is not a run of these files")
    return Judgement(subject, UNEVALUATED, "closure_hash_only", "the report holds the closure run's hashes, not its bytes, so a difference within the tier cannot be told from one beyond it")
