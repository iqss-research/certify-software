"""The re-execution check (paper S4.2, "Part 2: re-execute sampled steps";
docs/design/reexecution-check-v1.md).

With k > 0 the check draws k of the n_c replayable steps with the reader's own randomness,
rebuilds each drawn step's tree from its pre-state manifest (the stored blobs, or P* for a file
unchanged since deposit), runs the recorded script as at certification (rulebook.launch: its own
process, the frozen settings, s and i in the schema-named settings, the startup hook outside the
tree, the cap of paper 3.6), and compares what it wrote and captured with the record at the tier
the author earned. A step ends in the worst state among its judgements: failed; unevaluated, with
a reason code; re-executed against the disclosure (T2); replicated.

The comparison rules are in rulebook.judging. With `--fetch` the declared dependencies are
fetched again by their declared hash; with `--held` a reader who holds the confidential files
places them as declared; with `--closure-seed` each drawn step is also re-run under the step seed
derived from s0 and compared with the closure report's first run, which tests that the report is
a run of these files (the earlier steps are re-run first when they wrote the step's inputs).
"""

from __future__ import annotations

import math
import random
import tempfile
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace
from fractions import Fraction
from pathlib import Path
from typing import Any

from .audit import AuditResult
from .bundle import Bundle, StepView
from .capsule import environment_mismatches, hash_compared_mismatches, machine_capsule, probes_for, recorded_libraries, GPUUnavailable, probe_gpu
from .classify import is_runtime_cache
from .coverage import BlobReader, ByteSources, replayable_indices, unread_held_paths
from .declarations import DeclarationError, held_paths
from .fetch import FetchError, fetch_declared
from .held import HeldError, held_files
from .hooks import write_hooks
from .judging import judge_closure_seed, judge_step
from .spellings import CURRENT, Spellings
from .languages import LANGUAGES, Language, interpreter_for, language_of, STATA
from .stata import finish_launched, launch_folder, script_argument
from .launch import HOST, ContainerRunner, Runner, run_step, step_cap_ms
from .report import FAILED, UNEVALUATED, Judgement, ReexecutionSection, StepResult
from .pack import unpack
from .scratch import manifest_difference, manifest_of, write_tree
from .isolation import isolate
from .settings import frozen_settings, probe_environment, step_environment

JUDGED_TIERS = ("T0", "T0-meta", "T1", "T1-reported", "T2")


@dataclass(frozen=True)
class Plan:
    """What the reader asked for: how many steps, with which interpreters, and the reader's own limits."""
    k: int
    interpreters: Mapping[str, str] = field(default_factory=dict)
    decline_over_s: float | None = None             # a drawn step that took longer than this at certification is declined
    draw_seed: int | None = None                    # the reader's own randomness, fixed to repeat a draw; never the certificate's
    scratch_parent: Path | None = None
    machine: Mapping[str, Any] | None = None        # this machine as probed; tests pass one, the check probes otherwise
    fetch: bool = False                             # fetch the declared dependencies again, by their declared hash
    held: Mapping[str, Path] = field(default_factory=dict)      # declared path -> the reader's copy of a held file
    held_salt: bytes | None = None                  # the held salt file, to check those copies against their declarations
    closure_seed: bool = False                      # also re-run each drawn step under s0 and compare with the closure report's first run
    image: str | None = None                        # the container image to run the drawn steps in (the one kappa names, paper S2.1)

    @property
    def runner(self) -> Runner:
        return ContainerRunner(self.image) if self.image else HOST


@dataclass(frozen=True)
class Checked:
    """What the record check learned that re-execution needs (the findings' context)."""
    tier: str | None = None
    salt: bytes | None = None
    restricted: bool = False
    package_files: Mapping[str, bytes] | None = None
    audit: AuditResult | None = None
    closure_report: Mapping[str, Any] | None = None     # as finding 5 read it; the disclosure a T2 re-run is judged against
    spellings: Spellings = CURRENT                      # the spellings the certificate was written under (rulebook.spellings)
    reader_audit: AuditResult | None = None             # the audit under the current spellings: what the reader knows each step reads (2026-10-22)


# ---- the check -----------------------------------------------------------------------------------------------

def reexecute(bundle: Bundle, checked: Checked, plan: Plan) -> ReexecutionSection:
    """Part 2 over a bundle: the sample, then each drawn step rebuilt, run and judged."""
    steps = bundle.certificate.steps
    pre_states = bundle.manifests[:-1] if bundle.manifests else []
    section = ReexecutionSection(k=plan.k, n_c=0, n=len(steps))
    if checked.restricted and checked.salt is None:
        section.notes.append("a restricted deposit whose salt file is not in hand: nothing can be rebuilt (paper S3.5)")
        return section
    if len(pre_states) != len(steps):
        section.notes.append("the manifests a run leaves are not in hand, so no step can be rebuilt")
        return section
    sources, notes = byte_sources(bundle.blobs, checked, plan)
    section.notes.extend(notes)
    checked = _with_reader_audit(bundle, checked)
    scripts = [s.script for s in steps]
    replayable = replayable_indices(pre_states, scripts, sources.in_hand, _held(checked), checked.reader_audit)   # the current spelling: what the reader knows each step reads
    claimed = replayable_indices(pre_states, scripts, sources.in_hand, _held(checked), checked.audit, checked.spellings)
    if claimed != replayable:
        section.notes.append(f"under the certificate's own spellings {len(claimed)} step(s) count as replayable, under the current spelling "
                             f"{len(replayable)}: the reader chooses what to re-run by what it knows now, and finding 2.9 judges the claim by the "
                             "certificate's spellings (2026-10-22)")
    section.n_c = len(replayable)
    section.drawn = draw(replayable, plan.k, plan.draw_seed)
    if not section.drawn:
        section.notes.append("no step is replayable: every step's pre-state has a file whose bytes are not in hand")
        return section
    machine = _Machine(plan)
    for index in section.drawn:
        section.steps.append(_reexecute_step(bundle, checked, plan, index, machine, sources))
    section.notes.append(f"one faked step among the {section.n_c} replayable ones would be drawn with chance "
                         f"{detection_chance(section.n_c, len(section.drawn), 1):.2f} (paper Equation S8)")
    return section


def draw(replayable: Sequence[int], k: int, seed: int | None = None) -> list[int]:
    """k distinct steps from the replayable ones, uniformly without replacement, with the reader's
    own randomness (paper S4.2); all of them when k >= n_c."""
    if k <= 0 or not replayable:
        return []
    rng = random.Random(seed) if seed is not None else random.SystemRandom()
    return sorted(rng.sample(list(replayable), min(k, len(replayable))))


def detection_chance(n_c: int, k: int, m: int) -> float:
    """Equation S8: the chance that k uniform draws from n_c replayable steps include at least one
    of m faked ones; 1 when k exceeds the honest remainder, 0 with nothing to draw from."""
    if n_c <= 0 or k <= 0 or m <= 0:
        return 0.0
    if k > n_c - m:
        return 1.0
    return float(1 - Fraction(math.comb(n_c - m, k), math.comb(n_c, k)))


def byte_sources(blobs: BlobReader, checked: Checked, plan: Plan) -> tuple[ByteSources, list[str]]:
    """Where the rebuild takes bytes from: the blobs, P*, and what the reader supplied: the declared
    dependencies fetched again (`--fetch`) and the held files placed as declared (`--held`), each
    checked against its declaration; what could not be supplied is noted, never guessed."""
    supplied: dict[str, bytes] = {}
    pinned: dict[str, str] = {}
    notes: list[str] = []
    files = checked.package_files
    if plan.fetch:
        if files is None:
            notes.append("--fetch needs P* in hand, to read the declarations")
        else:
            try:
                fetched = fetch_declared(files)
                supplied.update(fetched.files)
                notes.append(f"{len(fetched.files)} declared dependencies fetched again and checked against their declared hashes")
            except FetchError as exc:
                notes.append(f"the declared dependencies could not be fetched: {exc}")
    if plan.held:
        if files is None:
            notes.append("--held needs P* in hand, to read the declarations")
        else:
            try:
                held = held_files(files, plan.held, plan.held_salt)
                supplied.update(held.files)
                pinned.update(held.digests)
                notes.append(f"{len(held.files)} held files placed as declared")
            except HeldError as exc:
                notes.append(f"the held files could not be placed: {exc}")
    return ByteSources(blobs, files, checked.salt, supplied, pinned), notes


# ---- one drawn step ------------------------------------------------------------------------------------------

class _Machine:
    """This machine's capsule, probed once per language under the rebuilt tree's settings."""

    def __init__(self, plan: Plan) -> None:
        self.plan = plan
        self._seen: dict[str, Mapping[str, Any]] = {}

    def capsule(self, language: Language, root: Path, library_names: Sequence[str] = (), gpu_declared: bool = False) -> Mapping[str, Any]:
        """The capsule of this machine for one language, with its versions of the add-on libraries named
        (the ones kappa recorded for that language), so hash-compared outputs can be judged (paper S4.2);
        with this machine's graphics processor when kappa recorded one (absent here: a mismatch)."""
        if self.plan.machine is not None:
            return self.plan.machine
        if language.name not in self._seen:
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True, dir=self.plan.scratch_parent, prefix="certified-probes-") as folder:
                isolation = isolate(Path(folder), self.plan.runner)            # probed as the certified run saw things: the private Python, the private home
                interpreters = {language.name: isolation.interpreter(language, interpreter_for(language, self.plan.interpreters))}
                probes = probes_for([language], interpreters, probe_environment(root, isolation.environment()), self.plan.runner, [root])
                self._seen[language.name] = self._capsule_of(language, probes, library_names, gpu_declared)
        return self._seen[language.name]

    def _capsule_of(self, language: Language, probes: list, library_names: Sequence[str], gpu_declared: bool) -> Mapping[str, Any]:
        gpu = None
        if gpu_declared:
            try:
                gpu = probe_gpu()
            except GPUUnavailable:
                gpu = None
        capsule = machine_capsule(probes, frozen_settings(), self.plan.runner, gpu)
        capsule["libraries"] = [{"name": name, "version": probes[0].library_version(name), "language": language.name} for name in library_names]
        return capsule


def _reexecute_step(bundle: Bundle, checked: Checked, plan: Plan, index: int, machine: _Machine, sources: ByteSources) -> StepResult:
    step = bundle.certificate.steps[index]
    result = StepResult(index, step.script)
    language = language_of(step.script)
    if language is None or not language.runnable:
        return _unevaluated(result, "declined", f"this software does not run {language.name if language is not None else 'this language'}")
    if checked.tier is None:
        return _unevaluated(result, "tier_unmeasured", "the tier is unmeasured (finding 5), so no step can be judged")
    if checked.tier not in JUDGED_TIERS:
        return _unevaluated(result, "tier_unmeasured", f"no step can be judged at tier {checked.tier!r}")
    if checked.tier == "T2" and checked.closure_report is None:
        return _unevaluated(result, "no_closure_report", "at T2 a step is judged against the closure report's per-output disclosure, "
                                                         "and the report is not in hand")
    recorded_ms = _recorded_duration_ms(step)
    if plan.decline_over_s is not None and recorded_ms is not None and recorded_ms > plan.decline_over_s * 1000:
        return _unevaluated(result, "declined", f"the step took {recorded_ms / 1000:.0f} s at certification, over the reader's limit of "
                                                f"{plan.decline_over_s:g} s")
    pre_state = bundle.manifests[index]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True, dir=plan.scratch_parent, prefix="certified-rerun-") as scratch, \
         tempfile.TemporaryDirectory(ignore_cleanup_errors=True, dir=plan.scratch_parent, prefix="certified-rerun-hooks-") as hooks_folder:
        root = Path(scratch)
        rebuilt = rebuild_tree(sources, pre_state, step.written_files, root, unread_held_paths(step.script, _held(checked), checked.reader_audit))
        if rebuilt.missing:
            return _unevaluated(result, "not_rebuilt", f"pre-state bytes not in hand: {rebuilt.missing[:5]}")
        placed = {path: digest for path, digest in pre_state.items() if path not in rebuilt.left_out}
        recorded = bundle.certificate.environment
        present = machine.capsule(language, root, [str(entry.get("name")) for entry in recorded_libraries(recorded, language.name)],
                                  gpu_declared=recorded.get("gpu") is not None)
        mismatches = environment_mismatches(recorded, present, language.name)
        if mismatches:
            return _unevaluated(result, "environment_mismatch", "; ".join(mismatches))
        hash_precondition = hash_compared_mismatches(recorded, present, language.name)
        hooks = write_hooks(Path(hooks_folder), bundle.certificate.seed, _capture_files_in(root))
        isolation = isolate(Path(hooks_folder) / "isolation", plan.runner)        # the reader's re-run is isolated as the certified run was
        environment = step_environment(bundle.certificate.seed, index, root, hooks)
        command, environment = isolation.launch(language, interpreter_for(language, plan.interpreters), script_argument(language, root, step.script), environment)
        launched = run_step(command, launch_folder(language, root, hooks.folder), environment, step_cap_ms(recorded_ms or 0) / 1000, plan.runner, [hooks.folder])
        if language is STATA:
            launched = finish_launched(hooks.folder, root, step.script, index, launched)   # the log is the transcript and decides the exit; the records are written
        after = manifest_of(root, checked.salt, sources.pinned)      # a held file keeps its declared hash (paper S9)
        fresh = {p: (root / p).read_bytes() for p, (_before, digest) in manifest_difference(placed, after).items()
                 if digest is not None and not is_runtime_cache(p)}
    result.duration_ms = (launched.end - launched.start) * 1000
    result.judgements = judge_step(step, index, placed, after, fresh, launched, bundle, checked, hash_precondition, rebuilt.left_out)
    if plan.closure_seed:
        result.closure_seed = _closure_seed_rerun(bundle, checked, plan, index, sources)
    return result


def _closure_seed_rerun(bundle: Bundle, checked: Checked, plan: Plan, index: int, sources: ByteSources) -> list[Judgement]:
    """The drawn step under the step seed derived from s0 (paper S4.2, "a re-run under the closure
    seed"): at once when every entry of M_i is an entry of M_0; otherwise from a fresh copy of P*
    with the earlier steps re-run first under s0, since they wrote the step's inputs."""
    report = checked.closure_report
    s0 = report.get("s0") if report is not None else None
    if not isinstance(s0, int) or isinstance(s0, bool):
        return [Judgement("under s0: step", UNEVALUATED, "no_closure_report", "the closure report, with its seed s0, is not in hand")]
    steps = bundle.certificate.steps
    first = bundle.manifests[0]
    pre_state = bundle.manifests[index]
    chain = [index] if all(first.get(path) == digest for path, digest in pre_state.items()) else list(range(index + 1))
    for j in chain:
        language = language_of(steps[j].script)
        if language is None or not language.runnable:
            return [Judgement("under s0: step", UNEVALUATED, "declined", f"step {j} is of a language this software does not run")]
    start_state = pre_state if chain == [index] else first
    parents = {path for j in chain for path in steps[j].written_files}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True, dir=plan.scratch_parent, prefix="certified-s0-") as scratch, \
         tempfile.TemporaryDirectory(ignore_cleanup_errors=True, dir=plan.scratch_parent, prefix="certified-s0-hooks-") as hooks_folder:
        root = Path(scratch)
        rebuilt = rebuild_tree(sources, start_state, dict.fromkeys(parents), root, unread_held_paths(steps[index].script, _held(checked), checked.reader_audit))
        if rebuilt.missing:
            return [Judgement("under s0: step", UNEVALUATED, "not_rebuilt", f"bytes not in hand for the re-run from P*: {rebuilt.missing[:5]}")]
        hooks = write_hooks(Path(hooks_folder), s0, _capture_files_in(root))
        isolation = isolate(Path(hooks_folder) / "isolation", plan.runner)
        before: Mapping[str, str] = {}
        for j in chain:
            if j == index:
                before = manifest_of(root, checked.salt, sources.pinned)
            step = steps[j]
            language = language_of(step.script)
            environment = step_environment(s0, j, root, hooks)
            command, environment = isolation.launch(language, interpreter_for(language, plan.interpreters), script_argument(language, root, step.script), environment)
            launched = run_step(command, launch_folder(language, root, hooks.folder), environment, step_cap_ms(_recorded_duration_ms(step) or 0) / 1000, plan.runner, [hooks.folder])
            if language is STATA:
                launched = finish_launched(hooks.folder, root, step.script, j, launched)
            if launched.exit_code != 0:
                how = "was stopped at its cap" if launched.timed_out else f"exited with status {launched.exit_code}"
                return [Judgement("under s0: step", FAILED, "exit", f"step {j} re-run under s0 {how}")]
        after = manifest_of(root, checked.salt, sources.pinned)
        fresh = {p: (root / p).read_bytes() for p, (_before, digest) in manifest_difference(before, after).items()
                 if digest is not None and not is_runtime_cache(p)}
    later_writes = {path for step in steps[index + 1:] for path in step.written_files}
    return judge_closure_seed(index, fresh, report, later_writes, checked.tier or "T0", checked.spellings)


@dataclass(frozen=True)
class Rebuilt:
    missing: list[str]          # pre-state paths whose bytes are not in hand (nothing was written when any)
    left_out: list[str]         # held files the step does not read, not in hand, left out of the tree


def rebuild_tree(sources: ByteSources, pre_state: Mapping[str, str], written_files: Mapping[str, Any], root: Path,
                 optional: Collection[str] = ()) -> Rebuilt:
    """The step's tree from its pre-state manifest (paper S4.2, "the rebuild"): at every path the
    bytes that hash to the recorded value, from the blobs, from P* or from what the reader
    supplied, and the parent folder of every path in the write-set. A held file the step does not
    read (`optional`) is left out when it is not in hand, as coverage allows (paper S3.5)."""
    files: dict[str, bytes] = {}
    missing: list[str] = []
    left_out: list[str] = []
    for path, digest in pre_state.items():
        data = sources.bytes_of(path, digest)
        if data is not None and path.endswith("/"):
            files.update({path + relative: content for relative, content in unpack(data).items()})   # a packed folder, from P* (paper S4.2)
        elif data is not None:
            files[path] = data
        elif path in optional:
            left_out.append(path)
        else:
            missing.append(path)
    if missing:
        return Rebuilt(sorted(missing), sorted(left_out))
    write_tree(root, files)
    for path in written_files:
        if ".." not in Path(path).parts:
            (root / path).parent.mkdir(parents=True, exist_ok=True)
    return Rebuilt([], sorted(left_out))


# ---- small helpers ----------------------------------------------------------------------------------------------

def _with_reader_audit(bundle: Bundle, checked: Checked) -> Checked:
    """The reader's own audit of P*, under the current spellings, beside the certificate's: which
    held entries a step reads is the reader's knowledge, not the certificate's claim (2026-10-22:
    an older certificate counted a step replayable without the held folder it named
    in a variable, and the re-run failed on the missing path)."""
    if checked.reader_audit is not None or checked.package_files is None:
        return checked if checked.reader_audit is not None else replace(checked, reader_audit=checked.audit)
    return replace(checked, reader_audit=bundle.profile.rerun_audit(checked.package_files) or checked.audit)


def _held(checked: Checked) -> set[str]:
    if checked.package_files is None:
        return set()
    try:
        return held_paths(checked.package_files)
    except DeclarationError:
        return set()


def _recorded_duration_ms(step: StepView) -> int | None:
    value = step.record.get("duration_ms")
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _capture_files_in(root: Path) -> dict[str, bytes]:
    """The deposited tree's capture files, for the hooks of the re-run (the ones the certified run loaded, finding 1.6)."""
    return {language.capture_file: (root / language.capture_file).read_bytes()
            for language in LANGUAGES if language.runnable and (root / language.capture_file).is_file()}


def _unevaluated(result: StepResult, reason: str, detail: str) -> StepResult:
    result.judgements = [Judgement("step", UNEVALUATED, reason, detail)]
    return result


