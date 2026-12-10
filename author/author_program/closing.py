"""Closing (paper 2.2, 2.3 and Appendix C): from the author's folder to the closed replication
dataset P*, its closure report and its packed bytes.

In order: preflight; the targets; the closed copy (the capture files added, the loading line
inserted at each target's head, the target list, the environment capsule); the source state;
the dependency audit and its refusals; the artifact manifest, with the public registries asked
about the vendored compiled files; the declared dependencies fetched; the two closure runs from
fresh scratch copies under s0; the grading and its refusals; the timeouts; the report; the pack.
The author's original is never modified.
"""

from __future__ import annotations

import re
import tempfile
from collections.abc import Sequence, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rulebook.ceilings import Ceilings
from rulebook import constants
from rulebook.advisories import advisories
from rulebook.artifacts import artifact_manifest
from rulebook.audit import AuditResult, audit, is_capture_code
from rulebook.capsule import GPUUnavailable, environment_capsule
from rulebook.classify import is_code, partition, under_library_root
from rulebook.declarations import declared_external
from rulebook.enc import enc
from rulebook.fetch import Fetched, FetchError, fetch_declared
from rulebook.grading import FileComparison
from rulebook.spot import SpotError, item_computations
from rulebook.hashing import file_digest, group_hash, path_bytes, salt_of, sha256_hex
from rulebook.held import HeldError, HeldFiles, held_files
from rulebook.isolation import isolate, network_advice, network_isolation
from rulebook.languages import Language, interpreter_for, languages_in, with_loading_line, without_bom
from rulebook.launch import ContainerRunner, HOST, Runner, step_cap_ms
from rulebook.objects import ToolBuild
from rulebook.pack import pack
from rulebook.registry import Lookup, PublicRegistries, Registry
from rulebook.settings import frozen_settings, probe_environment

from .advice import closing_advice
from .build import tool_build
from .capture_code import capture_files
from .grading import compare_outputs, dataset_tier, date_in_path
from .qcapture import capture_of
from .refusals import closing_refusals
from .spotcheck import check_items, item_refusals
from .report import closure_report
from .source_state import source_state
from .steps import RunOutcome, planned_steps, run_targets
from .tree import folder_advice, list_tree, preflight, read_tree, under_installation_folder



class ClosingRefused(Exception):
    """Closing stopped, with every cause named (paper 3.6). A stop after the two closure runs
    carries their report, so the author can read which outputs differed (2026-10-18)."""

    def __init__(self, problems: Sequence[str], report: bytes | None = None):
        super().__init__("; ".join(problems))
        self.problems = list(problems)
        self.report = report


@dataclass
class ClosingOptions:
    targets: list[str] | None = None                     # the author's confirmed order; None proposes the default
    s0: int = 1                                          # the author's closure seed
    interpreters: dict[str, str] = field(default_factory=dict)
    timeouts_ms: dict[str, int] = field(default_factory=dict)   # the author's per-script caps
    every_script_timeout_ms: int | None = None           # the author's cap for every script not capped by name
    closure_timeout_ms: int = constants.STEP_CAP_FLOOR_MS   # the cap during the closure runs, before any duration is known
    disclose_t2: bool = False                            # the deliberate disclosed-T2 route (refusal ii otherwise)
    attempts: int = 1                                    # closure pairs the software saw attempted (a self-report)
    scratch_parent: Path | None = None
    tool: ToolBuild | None = None
    held_sources: dict[str, Path] = field(default_factory=dict)   # a held file's declared path -> the author's local copy (paper S3.5)
    held_salt: Path | None = None                        # the held salt file; by default beside the dataset (declare.default_held_salt_path)
    image: str | None = None                             # a container image to run everything in; kappa records its digest (paper S2.1)
    packed: list[str] = field(default_factory=list)      # the folders to hash as one entry each (paper S2.1); closing writes the list into P*
    gpu: bool = False                                    # the author declares that the analysis uses a graphics processor; kappa records it (paper S2.1)
    registry: Registry | None = field(default_factory=PublicRegistries)   # the public package indexes asked about vendored compiled files; None declines (--no-registry)
    ceilings: Ceilings = field(default_factory=Ceilings.former)   # the archive's size, entry and blob ceilings, as it publishes them (rulebook.ceilings; 8 December 2026)

    @property
    def runner(self) -> Runner:
        return ContainerRunner(self.image) if self.image else HOST


@dataclass
class Closed:
    files: dict[str, bytes]                              # P*
    fetched: dict[str, bytes]                            # declared dependencies at their paths under the dependency root
    packed: bytes
    package_hash: str
    group_hashes: tuple[str, str, str, str]
    targets: list[str]
    languages: list[str]
    capsule: dict[str, Any]
    capture_record: dict[str, Any]
    source_state: dict[str, Any] | None
    external: list[list[str]]                            # the declared [locator, hash] pairs
    reached: list[list[str]]                             # what the fetch layer reached
    reseeds: list[list[Any]]                             # the audit's [path, line, form] lines
    data_paths: list[str]
    s0: int
    tier: str
    report: bytes
    report_hash: str
    baseline_records: list[dict[str, Any]]               # Q of the first closure run
    timeouts_ms: dict[str, int]
    held_sources: dict[str, str] = field(default_factory=dict)   # declared path -> local path, so the certified run finds the held files
    held_salt: str | None = None                                 # the held salt file's path
    warnings: list[str] = field(default_factory=list)            # closing advice (advice.py), printed, not deposited
    artifacts: list[list[Any]] = field(default_factory=list)     # the artifact manifest: [path, registry digest or None] per compiled file under the library root
    image: str | None = None                                     # the container image everything ran in, as the author named it (kappa holds its digest)

    @property
    def restricted(self) -> bool:
        """A restricted deposit: P* carries the salt file R (paper S3.5)."""
        return salt_of(self.files) is not None


def close(folder: Path, options: ClosingOptions | None = None) -> Closed:
    options = options or ClosingOptions()
    tool = options.tool or tool_build()
    scratch_parent = options.scratch_parent or Path(tempfile.gettempdir())
    listing = list_tree(folder)
    languages = languages_in(listing)
    packed = packed_entries(options.packed)
    refuse_if(preflight(folder, listing, languages, options.interpreters, scratch_parent, options.runner, packed, options.ceilings))
    original = read_tree(folder)                       # read only once preflight has checked the size
    targets = chosen_targets(original, options.targets)
    closed, capture_record = closed_copy(original, targets, languages)
    closed[constants.TARGET_ORDER_PATH] = ("\n".join(targets) + "\n").encode("utf-8")
    if packed:
        closed[constants.PACKED_FOLDER_LIST_PATH] = ("\n".join(packed) + "\n").encode("utf-8")
    try:
        capsule = _capsule(folder, languages, closed, options, tool, scratch_parent)
    except GPUUnavailable as exc:
        raise ClosingRefused([f"the author declared graphics-processor use, but {exc}"]) from exc
    closed[constants.CAPSULE_PATH] = enc(capsule)
    found = audit(closed)
    refuse_if(closing_refusals(closed, found))
    refuse_if(_declaration_refusals(closed, targets))
    artifacts, registry_notes = _artifacts(closed, options)
    fetched = fetched_of(closed)
    held = held_of(closed, options)
    first = _closure_run(closed, targets, options, fetched.files, held, scratch_parent, found)
    second = _closure_run(closed, targets, options, fetched.files, held, scratch_parent, found)
    comparisons = compare_outputs(first.outputs, second.outputs, first.output_bytes(), second.output_bytes())
    tier = dataset_tier(comparisons)
    packed = pack(closed)
    package_hash = sha256_hex(packed)
    baseline, comparison = capture_of(first), capture_of(second)
    report = closure_report(package_hash=package_hash, s0=options.s0, attempts=options.attempts, comparisons=comparisons, tier=tier,
                            values=(baseline.records, comparison.records), date_in_path=[])
    problems = _grading_refusals(first, second, tier, options.disclose_t2, comparisons)
    if problems:
        advice = [f"Also: {line}" for line in closing_advice(first, second, comparisons, closed)]       # what the runs showed besides (2026-10-19)
        raise ClosingRefused(problems + advice, report)   # the report goes with the stop: it says which outputs differed and by how much
    refuse_if(_item_refusals(closed, options, fetched.files, held, scratch_parent))
    return Closed(
        files=closed, fetched=fetched.files, packed=packed, package_hash=package_hash, group_hashes=_group_hashes(closed, found),
        targets=targets, languages=[language.name for language in languages], capsule=capsule, capture_record=capture_record,
        source_state=source_state(folder), external=declared_external(closed), reached=fetched.reached, reseeds=found.reseeds,
        data_paths=found.data_paths, s0=options.s0, tier=tier, report=report, report_hash=sha256_hex(report),
        baseline_records=baseline.records, timeouts_ms=_timeouts(targets, options, first, second),
        held_sources={path: str(Path(source).resolve()) for path, source in options.held_sources.items()},
        held_salt=str(options.held_salt.resolve()) if options.held_salt is not None else None,
        warnings=closing_advice(first, second, comparisons, closed) + registry_notes + audit_advice(found)
        + network_advice(network_isolation(bool(options.image)))
                 + [advisory.sentence for advisory in advisories(closed)] + folder_advice(listing),
        artifacts=artifacts,
        image=options.image,
    )


# ---- the pieces, in the order closing takes them ------------------------------------------------------

def _capsule(folder: Path, languages: Sequence[Language], closed: Mapping[str, bytes], options: ClosingOptions, tool: ToolBuild,
             scratch_parent: Path) -> dict[str, Any]:
    """kappa, probed as a step would see things (rulebook.isolation, 2026-10-19): the private
    Python over the author's interpreter, the private home, the tree's own library; and how the
    runs are denied the network, recorded."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True, dir=scratch_parent, prefix="certified-probes-") as probes_folder:
        isolation = isolate(Path(probes_folder), options.runner)
        interpreters = {language.name: isolation.interpreter(language, interpreter_for(language, options.interpreters)) for language in languages}
        return environment_capsule(languages, interpreters, _authors_code(closed), frozen_settings(), tool,
                                   probe_environment(folder, isolation.environment()), options.runner, [folder], gpu=options.gpu,
                                   network_isolation=isolation.network)


def audit_advice(found: AuditResult) -> list[str]:
    """The audit's unresolved references, for the author (2026-10-19): a relative path nothing in
    the deposit holds or writes, a working-directory change naming no folder of it, or an outside
    reference in a script the run never executes. The closure runs decided; these are shown."""
    return [f"{script} reads {reference!r}, which is {why}; the practice runs completed, so the run did not need it, or found it under another name"
            for script, reference, why in found.unresolved]


def _authors_code(closed: Mapping[str, bytes]) -> dict[str, bytes]:
    """The scripts whose library calls kappa records: the author's own code files, not the text files of a
    vendored package (its tests and demos load what the analysis never does) and not the capture code."""
    return {p: b for p, b in closed.items() if is_code(p) and not under_library_root(p) and not is_capture_code(p)}


def refuse_if(problems: Sequence[str]) -> None:
    if problems:
        raise ClosingRefused(problems)


def default_targets(files: Mapping[str, bytes]) -> list[str]:
    """The scripts nothing else calls, in path order; every script when every one is called
    (paper 2.2, "Entry scripts"). Files under the library root, the capture code, the declared
    item computations' scripts (paper S3.2) and the scripts of an installation folder (renv's
    activate.R, a virtual environment) are never proposed."""
    scripts = [p for p in files if is_code(p) and not p.startswith(constants.LIBRARY_ROOT) and not is_capture_code(p) and p not in item_scripts(files)
               and not under_installation_folder(p)]
    called = {callee for _, callee in audit(files).invoked}
    roots = [p for p in scripts if p not in called]
    return sorted(roots or scripts, key=path_bytes)


def item_scripts(files: Mapping[str, bytes]) -> set[str]:
    """The declared item computations' scripts: code like any other, never a target (paper S3.2)."""
    try:
        return {d.script for d in item_computations(files)}
    except SpotError:
        return set()                                  # a broken declaration is refused at closing, before any run


def chosen_targets(files: Mapping[str, bytes], requested: list[str] | None) -> list[str]:
    if requested is None:
        return default_targets(files)
    problems = [f"the target {t!r} is not a script of the replication dataset" for t in requested
                if t not in files or not is_code(t) or t.startswith(constants.LIBRARY_ROOT)]
    refuse_if(problems)
    if len(set(requested)) != len(requested):
        raise ClosingRefused(["a target is listed twice"])
    return list(requested)


def closed_copy(original: Mapping[str, bytes], targets: Sequence[str], languages: Sequence[Language]) -> tuple[dict[str, bytes], dict[str, Any]]:
    """P*'s files before the target list and the capsule are added, and the capture-code record
    (paper 2.1): h_c^- over the author's code, each touched target's before and after hashes,
    the added files."""
    added = capture_files(languages)
    taken = sorted(set(added) & set(original))
    if taken:
        raise ClosingRefused([f"the tree already carries a file named like the capture code: {taken}"])
    closed = dict(original)
    closed.update(added)
    salt = salt_of(original)                                # a restricted deposit's R salts these per-file hashes too
    authored = {p: without_bom(b) if p in targets else b for p, b in original.items()}   # a target's byte-order mark cannot follow the loading line
    touched: dict[str, list[str]] = {}
    for step in planned_steps(targets):
        closed[step.target] = with_loading_line(step.language, authored[step.target])
        touched[step.target] = [file_digest(step.target, authored[step.target], salt), file_digest(step.target, closed[step.target], salt)]
    record = {"code_hash_pre": group_hash({p: b for p, b in authored.items() if is_code(p)}, salt), "touched": touched, "added": sorted(added)}
    return closed, record


def _artifacts(closed: Mapping[str, bytes], options: ClosingOptions) -> tuple[list[list[Any]], list[str]]:
    """The artifact manifest (paper S2.3): the compiled files under the library root, each with the
    registry digest it matches or none. The public indexes are asked unless the author declined;
    a package they could not be asked about is recorded as matching none and said in the warnings."""
    if options.registry is None:
        return artifact_manifest(closed), []
    lookup = Lookup(options.registry, closed)
    return artifact_manifest(closed, lookup), lookup.notes


def fetched_of(closed: Mapping[str, bytes]) -> Fetched:
    try:
        return fetch_declared(closed)
    except FetchError as exc:
        raise ClosingRefused([f"(vi) {exc}"]) from exc


def held_of(closed: Mapping[str, bytes], options: ClosingOptions) -> HeldFiles:
    """The held files the author named, checked against their declarations (refusal vi: a declared
    file that cannot be placed as declared)."""
    salt = options.held_salt.read_bytes() if options.held_salt is not None and options.held_salt.is_file() else None
    try:
        return held_files(closed, options.held_sources, salt)
    except HeldError as exc:
        raise ClosingRefused([f"(vi) {exc}"]) from exc


def _closure_run(closed: Mapping[str, bytes], targets: list[str], options: ClosingOptions, fetched: Mapping[str, bytes],
                 held: HeldFiles, scratch_parent: Path, found: AuditResult | None = None) -> RunOutcome:
    caps = {t: _author_cap(t, options) or options.closure_timeout_ms for t in targets}
    outcome = run_targets(closed, targets, options.s0, interpreters=options.interpreters, timeouts_ms=caps, scratch_parent=scratch_parent, runner=options.runner,
                          fetched=fetched, held=held, blob_bytes=options.ceilings.blob_bytes)
    if not outcome.completed:
        raise ClosingRefused([f"TF: a closure run did not complete: {outcome.failure}{_failure_advice(outcome.failure, found)}"])
    return outcome


def _failure_advice(failure: str, found: AuditResult | None) -> str:
    """What the audit had noted about the script that failed: a path it reads that nothing in the
    deposit holds or writes, the usual cause of `cannot open the connection` and `No such file`
    (2026-10-19: `source("helpers.R")` spelled from the script's own folder)."""
    notes = [f"{script} reads {reference!r}, which is {why}" for script, reference, why in (found.unresolved if found is not None else [])
             if f"({script})" in failure]
    advice = f" The audit had noted before the run: {'; '.join(notes)}." if notes else ""
    missing_command = STATA_MISSING_COMMAND.search(failure)
    if missing_command:
        return advice + (f" Stata could not find the command {missing_command.group(1)!r}: the run sees only Stata's own commands and the"
                         " add-ons copied into the dataset's library (.certified/lib/stata/), never the ones installed on this computer."
                         " Run `certify vendor` first, which copies every add-on package the scripts use, then close again.")
    if notes or any(phrase in failure for phrase in MISSING_FILE_PHRASES):
        advice += (" Every run starts in the dataset's root folder, whatever folder the script is in: a path written from the script's own "
                   "folder ('helpers.R' for code/helpers.R, '../data/x.csv') is spelled from the root instead ('code/helpers.R', 'data/x.csv').")
    return advice


# what R and Python say when a path spelled from the script's own folder is not found from the root
MISSING_FILE_PHRASES = ("cannot open", "No such file", "FileNotFoundError", "does not exist", "not found")
# what Stata says when an add-on command is not on the run's ado-path (r(111); 2026-11-09)
STATA_MISSING_COMMAND = re.compile(r"command (\S+) not found as either built-in or ado-file")


def _declaration_refusals(closed: Mapping[str, bytes], targets: Sequence[str]) -> list[str]:
    """A broken item-computation declaration, or one naming a target, stops before any run (paper S3.2)."""
    try:
        declared = item_computations(closed)
    except SpotError as exc:
        return [f"(spot) {exc}"]
    return [f"(spot) the item script {d.script} is a target; an item computation's script is never a target" for d in declared if d.script in targets]


def _item_refusals(closed: Mapping[str, bytes], options: ClosingOptions, fetched: Mapping[str, bytes], held: HeldFiles,
                   scratch_parent: Path) -> list[str]:
    """The closure runs check the declared item computations the same way the certified run does,
    under s0, so one that does not reproduce stops at closing, where the author can fix it (paper S3.2)."""
    try:
        checks = check_items(closed, options.s0, interpreters=options.interpreters, scratch_parent=scratch_parent, fetched=fetched, held=held,
                             runner=options.runner)
    except SpotError as exc:
        return [f"(spot) {exc}"]
    return item_refusals(checks)


def packed_entries(folders: Sequence[str]) -> list[str]:
    """The author's packed folders as the list spells them: each path with one trailing slash."""
    return [f.rstrip("/") + "/" for f in folders if f.strip("/")]


NAMED_T2_FILES = 8                   # how many differing outputs the T2 stop names; the report names them all


def _grading_refusals(first: RunOutcome, second: RunOutcome, tier: str, disclose_t2: bool,
                      comparisons: Mapping[str, FileComparison]) -> list[str]:
    moments = (datetime.fromtimestamp(first.started_at, timezone.utc), datetime.fromtimestamp(second.started_at, timezone.utc),
               datetime.now(timezone.utc))
    problems = [f"(vii) a closure run wrote a path spelling the current date or time: {path}"
                for path in date_in_path(set(first.outputs) | set(second.outputs), moments)]
    problems += [f"(ix) a closure run created, changed or deleted something under the packed folder {path}"
                 for path in sorted(p for p in set(first.outputs) | set(second.outputs) if p.endswith("/"))]
    if tier == "T2" and not disclose_t2:
        differing = [path for path, comparison in comparisons.items() if comparison.tier == "T2"]
        named = ", ".join(differing[:NAMED_T2_FILES]) + (f" and {len(differing) - NAMED_T2_FILES} more" if len(differing) > NAMED_T2_FILES else "")
        problems.append(f"(ii) the two closure runs reached T2 on the ordinary route: the outputs that differed are {named} "
                        "(the closure report in the working folder measures each); fix the cause, or take the disclosed route")
    return problems


def _author_cap(target: str, options: ClosingOptions) -> int | None:
    """The cap the author set for this script: by name, else for every script; None when the author set none."""
    return options.timeouts_ms.get(target) or options.every_script_timeout_ms


def _timeouts(targets: list[str], options: ClosingOptions, first: RunOutcome, second: RunOutcome) -> dict[str, int]:
    """The author's cap where given; otherwise three times the longer closure run, never under an hour (paper 3.6)."""
    return {t: _author_cap(t, options) or step_cap_ms(max(first.durations_ms[t], second.durations_ms[t]))
            for t in targets}


def _group_hashes(closed: Mapping[str, bytes], found: AuditResult) -> tuple[str, str, str, str]:
    groups = partition(closed, found.data_paths)
    if groups.data is None or groups.inputs is None:        # partition leaves them out only when it is given no data paths
        raise ValueError("the closed copy could not be divided into its four groups")
    salt = salt_of(closed)                                  # a restricted deposit salts every per-file hash (paper S3.5)
    return (group_hash(groups.code, salt), group_hash(groups.data, salt), group_hash(groups.inputs, salt), group_hash(groups.environment, salt))


__all__ = ["Closed", "ClosingOptions", "ClosingRefused", "close", "default_targets", "chosen_targets", "closed_copy", "fetched_of", "held_of", "refuse_if"]
