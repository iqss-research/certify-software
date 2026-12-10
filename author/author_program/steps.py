"""The run engine (paper 3.2): the targets in order, one process each, from a fresh scratch copy
of the closed tree under the frozen settings and a seed. Before each step the pre-state
manifest; during it the transcript and the process observations; after it the written files as
blobs up to the archive's blob ceiling (capture files always) and the step record. The outputs are read off the
manifests. The two closure runs (under s0) and the certified run (under s) are this one
procedure.
"""

from __future__ import annotations

import os
import tempfile
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psutil

from rulebook import constants
from rulebook.ceilings import FORMER_BLOB_BYTES
from rulebook.classify import is_runtime_cache
from rulebook.hashing import file_digest, hook_records_digest, path_bytes, salt_of, transcript_digest
from rulebook.held import HeldFiles, HeldGuard, held_guard
from rulebook.hooks import Hooks, read_records, write_hooks
from rulebook.languages import LANGUAGES, Language, interpreter_for, language_of, STATA
from rulebook.stata import finish_step, launch_folder, script_argument
from rulebook.launch import HOST, TIMED_OUT_EXIT, Runner, remaining_output, start_step, wait_step
from rulebook.merkle import manifest_root
from rulebook.scratch import manifest_difference, manifest_of, write_tree
from rulebook.isolation import Isolation, LoadedLibrary, isolate, loaded_outside
from rulebook.settings import step_environment

from .capture_code import capture_files
from .sampler import CONTAINER_SAMPLER_NAME, SAMPLER_NAME, ContainerSampler, ProcessSampler, ObservedProcess

SURVIVOR_WAIT_SECONDS = 2          # how long a stopped leftover process is given to go
WINDOWS = os.name == "nt"
SHOWN_WRITTEN = 5                   # how many of a failed step's written files the failure names
SESSION_GRACE_SECONDS, SESSION_POLL_SECONDS = 5.0, 0.1   # how long a step's session may take to empty before what is left counts as leftover: a worker still starting when its parent exits needs seconds to write its hook record and go
TEXT_TAIL_BYTES, TEXT_TAIL_SHOWN = 4000, 600   # how much of the newest written text file is read, and shown


class RunError(Exception):
    """A run that cannot even start: a target of a language that is not run here."""


@dataclass
class StepOutcome:
    exit_code: int
    start: int
    end: int
    transcript: bytes
    processes: list[list[Any]]             # the sampler's records, as the step record lists them
    timed_out: bool
    leftovers: list[list[Any]] = field(default_factory=list)   # processes the step left running, stopped at its end (same spelling)
    held_open: bool = False                # the step's own process had exited, but what it started kept the step going to its timeout
    sampler: str = SAMPLER_NAME            # which sampler observed the processes (the step record names it)
    loaded_outside: list[LoadedLibrary] = field(default_factory=list)   # libraries the step loaded from outside the deposited files (isolation.py)

    @property
    def duration_ms(self) -> int:
        """In whole seconds, as the step record's start and end are (a change would change the certificate)."""
        return (self.end - self.start) * 1000


@dataclass
class RunOutcome:
    seed: int
    started_at: int
    manifests: list[dict[str, str]] = field(default_factory=list)     # M_0 ... M_n
    steps: list[dict[str, Any]] = field(default_factory=list)          # the step records r_i
    transcripts: dict[int, bytes] = field(default_factory=dict)
    blobs: dict[str, bytes] = field(default_factory=dict)              # written files by hash
    oversize: list[str] = field(default_factory=list)
    durations_ms: dict[str, int] = field(default_factory=dict)
    hook_records: list[list[int]] = field(default_factory=list)      # [pid, parent pid, seated seed] per launched process (hooks.py)
    hook_records_hash: str | None = None                               # H of the hook-record file, stored among the blobs (evidence set)
    spot_check: dict[str, Any] | None = None                           # the spot-check record (paper S3.2), set after the run; null when nothing is declared
    leftovers: dict[int, list[list[Any]]] = field(default_factory=dict)  # by step index: the processes it left running, stopped (advice.py)
    loaded: list[LoadedLibrary] = field(default_factory=list)          # every library the run's processes had loaded when they ended (duty 10; not deposited)
    failure: str | None = None

    @property
    def completed(self) -> bool:
        return self.failure is None

    @property
    def outputs(self) -> dict[str, str]:
        """o: the files of M_n new or changed against M_0 (paper 3.2)."""
        first, last = self.manifests[0], self.manifests[-1]
        return {p: h for p, h in last.items() if first.get(p) != h}

    def output_bytes(self) -> dict[str, bytes]:
        """The outputs stored as bytes (every output at or below the ceiling)."""
        return {p: self.blobs[h] for p, h in self.outputs.items() if h in self.blobs}


@dataclass(frozen=True)
class PlannedStep:
    """One target of the run: its index, its path and its language."""
    index: int
    target: str
    language: Language


@dataclass(frozen=True)
class Recording:
    """A recording run (certify record, paper S3.2): where the capture code appends each service
    call, and the variables the scripts need to reach the service live (a credential the author
    gave now), set for this run alone and written nowhere."""
    path: Path
    environment: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class RunContext:
    """What every step of one run shares: the scratch copy, the seed, the runtimes, the caps, the
    hooks; for a restricted deposit its salt file R, under which every manifest entry, blob name
    and evidence hash is taken (paper S9); and the held files, pinned to their declared hashes."""
    root: Path
    seed: int
    interpreters: Mapping[str, str]
    timeouts_ms: Mapping[str, int]
    hooks: Hooks
    salt: bytes | None = None
    held: Mapping[str, str] = field(default_factory=dict)
    runner: Runner = HOST                     # this machine, or the deposited container image (paper S2.1)
    recording: Recording | None = None        # certify record: the capture code sends service calls live and appends each to a file (paper S3.2)
    isolation: Isolation | None = None        # the run's private home, private Python and denied network (rulebook.isolation; 2026-10-19)
    blob_bytes: int = FORMER_BLOB_BYTES       # the archive's blob ceiling: a written file above it is kept by hash alone (rulebook.ceilings)


def run_targets(files: Mapping[str, bytes], targets: list[str], seed: int, *, interpreters: Mapping[str, str],
                timeouts_ms: Mapping[str, int], scratch_parent: Path, fetched: Mapping[str, bytes] | None = None,
                held: HeldFiles | None = None, runner: Runner = HOST, recording: Recording | None = None,
                discovery: bool = False, blob_bytes: int = FORMER_BLOB_BYTES) -> RunOutcome:
    """One run of the closed tree plus the fetched dependencies and the held files, under `seed`,
    on this machine or inside the container image the runner names; with `recording`, the
    capture code sends service calls live and appends each to that file (certify record); with
    `discovery`, the one run meant to see the author's installation (certify vendor), whose
    loaded libraries are the outcome, not a refusal. `blob_bytes` is the archive's blob ceiling
    (the receipt's, for the certified run): a written file above it is kept by hash alone."""
    plan = planned_steps(targets)
    fetched = fetched or {}
    held = held or HeldFiles()
    salt = salt_of(files)
    outcome = RunOutcome(seed=seed, started_at=int(time.time()))
    _store_fetched(fetched, outcome, salt, blob_bytes)
    # ignore_cleanup_errors: a process that outlived its step may still hold a file when the folder goes (Windows locks it); a leftover folder is no crash (2026-10-19)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True, dir=scratch_parent, prefix="certified-run-") as scratch, \
         tempfile.TemporaryDirectory(ignore_cleanup_errors=True, dir=scratch_parent, prefix="certified-hooks-") as hooks_folder:
        hooks = write_hooks(Path(hooks_folder), seed, capture_files(LANGUAGES))   # outside the tree, for the processes the steps launch
        isolation = isolate(Path(hooks_folder) / "isolation", runner, discovery)   # likewise outside the tree, for the run
        context = RunContext(Path(scratch), seed, interpreters, timeouts_ms, hooks, salt, held.digests, runner, recording, isolation, blob_bytes)
        write_tree(context.root, {**files, **fetched, **held.files})
        guard = held_guard(held)
        outcome.manifests.append(manifest_of(context.root, salt, held.digests))
        for step in plan:
            outcome.failure = _run_and_record(context, step, outcome, guard)
            if outcome.failure is not None:
                break
        outcome.hook_records = read_records(hooks)
        records_bytes = hooks.records.read_bytes() if hooks.records.is_file() else b""
        outcome.hook_records_hash = hook_records_digest(records_bytes, salt)
        outcome.blobs[outcome.hook_records_hash] = records_bytes       # the evidence set keeps the file (constants.HOOK_RECORDS_FILE)
    return outcome


def planned_steps(targets: list[str]) -> list[PlannedStep]:
    """The targets with their languages; refuses a target of a language this program does not run."""
    plan = []
    for index, target in enumerate(targets):
        language = language_of(target)
        if language is None or not language.runnable:
            raise RunError(f"the target {target!r} is not a script of a language this program runs")
        plan.append(PlannedStep(index, target, language))
    return plan


def _store_fetched(fetched: Mapping[str, bytes], outcome: RunOutcome, salt: bytes | None, blob_bytes: int) -> None:
    """A fetched dependency is a blob of the evidence set (paper 3.2), at or below the blob
    ceiling, named as its manifest entry names it (salted under R for a restricted deposit)."""
    for path, data in fetched.items():
        if len(data) <= blob_bytes:
            outcome.blobs[file_digest(path, data, salt)] = data


def _run_and_record(context: RunContext, step: PlannedStep, outcome: RunOutcome, guard: HeldGuard) -> str | None:
    """Runs one step and adds what it left to the outcome; returns why the run stops here, if it does.
    A step that changed or removed a held file stops the run before anything of it is stored."""
    observed = _run_step(context, step)
    if observed.leftovers:
        outcome.leftovers[step.index] = observed.leftovers
    if context.isolation is not None:
        outcome.loaded = context.isolation.loaded()
    altered = guard.changed(context.root)
    if altered:
        return f"step {step.index} ({step.target}) changed the held file(s) {altered[:3]}; held files are read only and their bytes are never stored"
    before = outcome.manifests[-1]
    after = manifest_of(context.root, context.salt, context.held)
    written = manifest_difference(before, after)
    _store_written(context.root, written, step.index, outcome, context.blob_bytes)
    outcome.steps.append(_step_record(step, observed, before, written, after, context.salt))
    outcome.transcripts[step.index] = observed.transcript
    outcome.durations_ms[step.target] = observed.duration_ms
    outcome.manifests.append(after)
    return _failure(step, observed, after, context, written)


def _failure(step: PlannedStep, observed: StepOutcome, after: Mapping[str, str], context: RunContext,
             written: Mapping[str, tuple[str | None, str | None]] | None = None) -> str | None:
    """A runtime-cache path left in the tree, a non-zero exit (a stop at the timeout counts as one),
    or, outside a discovery run, a library loaded from outside the deposited files."""
    cached = sorted(p for p in after if is_runtime_cache(p))
    if cached:
        return f"step {step.index} ({step.target}) left a runtime-cache path in the tree: {cached[:3]}"
    if observed.exit_code != 0:
        return (f"step {step.index} ({step.target}) {_how_it_ended(observed)}" + _transcript_tail(observed.transcript)
                + _written_hint(context.root, written or {}, observed.transcript))
    if observed.loaded_outside and not (context.isolation is not None and context.isolation.discovery):
        named = "; ".join(f"{lib.name}{' ' + lib.version if lib.version else ''} from {lib.path}" for lib in observed.loaded_outside[:3])
        return (f"(i) undeclared external reference: step {step.index} ({step.target}) loaded {named}, outside the deposited files; "
                "the runs load libraries from the tree alone: copy it in with certify vendor, or take the reference out")
    return None


def _how_it_ended(observed: StepOutcome) -> str:
    if not observed.timed_out:
        return f"exited with status {observed.exit_code}"
    started = "; ".join(sorted({record[4] for record in observed.leftovers})) or "a process the sampler did not see"
    if observed.held_open:
        return ("had exited, but the step ended only at its timeout: what the script started kept running and held the step's output "
                f"open ({started}); the program stopped it; make the script wait for the work it starts, or close that work's output")
    if observed.leftovers:
        return f"was stopped at its timeout, and so was what it had started ({started})"
    return "was stopped at its timeout"


# ---- one step -----------------------------------------------------------------------------------------------

def _run_step(context: RunContext, step: PlannedStep) -> StepOutcome:
    interpreter = interpreter_for(step.language, context.interpreters)
    environment = step_environment(context.seed, step.index, context.root, context.hooks)
    mounts = [context.hooks.folder]
    if context.recording is not None:
        environment.update(context.recording.environment)
        environment[constants.RECORD_ENV_VAR] = "1"
        environment[constants.RECORDING_ENV_VAR] = str(context.recording.path)
        mounts.append(context.recording.path.parent)
    isolation = context.isolation or isolate(context.hooks.folder / "isolation", context.runner)
    loaded_before = len(isolation.loaded())
    folder = launch_folder(step.language, context.root, context.hooks.folder)          # Stata starts outside the tree: its batch log lands there (rulebook.stata)
    command, environment = isolation.launch(step.language, interpreter, script_argument(step.language, context.root, step.target), environment,
                                            allow_network=context.recording is not None)
    launch = context.runner.wrap(command, folder, environment, mounts)
    start = int(time.time())
    process = start_step(launch.argv, folder, launch.environment)
    sampler = ContainerSampler(launch.container, environment=launch.environment) if launch.container else ProcessSampler(process.pid)
    sampler.start()
    waited = wait_step(process, context.timeouts_ms[step.target] / 1000)
    transcript, timed_out = waited.transcript, waited.timed_out
    if timed_out:
        context.runner.stop(launch)
    processes = sampler.stop()
    leftovers = []
    if launch.container is None and timed_out:
        leftovers = _stop_survivors(sampler)                       # the stop has ended the tree; what was running at the cap is named from the samples
        leftovers += [record.as_list() for record in sampler.seen_at_the_end() if record.pid not in {r[0] for r in leftovers}]
    elif launch.container is None:
        _settle(sampler, process.pid)                             # workers still exiting with their parent are not leftovers
        leftovers = _stop_survivors(sampler) + _stop_session(process.pid, set())
    if timed_out:
        transcript = remaining_output(process)          # once the survivors are stopped, so none of them holds the output open
    end = int(time.time())
    exit_code = TIMED_OUT_EXIT if timed_out else process.returncode
    if step.language is STATA:                                   # the log is the transcript and decides the exit; the records are written into the tree
        transcript, exit_code = finish_step(context.hooks.folder, context.root, step.target, step.index, transcript, exit_code, timed_out)
    held_open = timed_out and waited.exited_before_stop                                      # not killed: it had exited on its own
    return StepOutcome(exit_code, start, end, transcript, processes, timed_out, leftovers, held_open,
                       CONTAINER_SAMPLER_NAME if launch.container else SAMPLER_NAME,
                       loaded_outside(isolation.loaded()[loaded_before:], context.root))


def _stop_survivors(sampler: ProcessSampler) -> list[list[Any]]:
    """A step's work ends with its process. Whatever it left running is stopped here, so that no
    later step, and no reader re-executing one step at a time, depends on it; the records go to
    the author as advice (advice.py)."""
    survivors = sampler.survivors()
    stopped = []
    for record in survivors:
        try:
            process = psutil.Process(record.pid)
            process.kill()
            stopped.append(process)
        except psutil.Error:
            continue
    psutil.wait_procs(stopped, timeout=SURVIVOR_WAIT_SECONDS)
    return [record.as_list() for record in survivors]


def _settle(sampler: ProcessSampler, session: int, seconds: float = SESSION_GRACE_SECONDS, windows: bool = WINDOWS) -> None:
    """A moment for what the step started to end on its own once the step's process has exited:
    cluster workers and helpers that end with their parent need it, and counting them as leftovers,
    or stopping them before they wrote their hook record, gave a false warning and a false
    unhooked-process mark (2026-10-22). The sampled processes are watched on every platform, the
    whole session on a Mac and Linux. What is still alive afterwards is a leftover."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and (sampler.survivors() or (not windows and _session_members(session))):
        time.sleep(SESSION_POLL_SECONDS)


def _session_members(session: int) -> list[int]:
    members = []
    for pid in psutil.pids():
        if pid == session:
            continue
        try:
            if os.getsid(pid) == session:
                members.append(pid)
        except OSError:
            continue
    return members


def _stop_session(session: int, already: set[int], windows: bool = WINDOWS) -> list[list[Any]]:
    """Every process still in the step's session (the step was started as a session of its own,
    which its descendants inherit) that the sampler never saw: a child started and left behind
    within one sample, as a probe did after an h2o case (2026-10-21). Each is stopped like
    a survivor and recorded from what the system still shows, with no executable hash. On
    Windows the job object ends the tree, unrecorded."""
    if windows:
        return []
    now = int(time.time())
    found: list[tuple[psutil.Process, ObservedProcess]] = []
    for pid in psutil.pids():                                     # the session id first, a cheap system call: nothing of an unrelated process is read
        if pid in already or pid == session:
            continue
        try:
            if os.getsid(pid) != session:
                continue
            process = psutil.Process(pid)
            info = process.as_dict(["ppid", "exe", "cmdline"], ad_value=None)
            process.kill()
        except Exception:                                         # gone meanwhile, not ours to read, or a process psutil cannot describe on this platform
            continue
        found.append((process, ObservedProcess(pid, info.get("ppid") or 0, info.get("exe") or "", None, " ".join(info.get("cmdline") or []), now, now)))
    psutil.wait_procs([process for process, _record in found], timeout=SURVIVOR_WAIT_SECONDS)
    return [record.as_list() for _process, record in found]


def _store_written(root: Path, written: Mapping[str, tuple[str | None, str | None]], index: int, outcome: RunOutcome, blob_bytes: int) -> None:
    """Every written file as a blob at or below the blob ceiling; capture files always; above it only the hash."""
    capture_file = constants.CAPTURE_FILE_PATTERN.format(i=index)
    for path, (_before, after) in written.items():
        if after is None:
            continue
        if path.endswith("/"):                 # a packed folder's entry (paper S2.1): the write-set names it, and that is refusal ix; nothing to store
            continue
        data = (root / path).read_bytes()
        if len(data) > blob_bytes and path != capture_file:
            outcome.oversize.append(path)
        else:
            outcome.blobs[after] = data


def _step_record(step: PlannedStep, observed: StepOutcome, before: Mapping[str, str],
                 written: Mapping[str, tuple[str | None, str | None]], after: Mapping[str, str], salt: bytes | None) -> dict[str, Any]:
    """r_i as step-record.json spells it (with the paper's names for R_Mi and H_Li)."""
    return {
        "index": step.index, "script": step.target, "language": step.language.name,
        "completed": observed.exit_code == 0, "exit": observed.exit_code,
        "start": observed.start, "end": observed.end, "duration_ms": observed.duration_ms,
        "pre_state_root": manifest_root(before),
        "written_files": [[path, [pair[0], pair[1]]] for path, pair in sorted(written.items(), key=lambda item: path_bytes(item[0]))],
        "capture_file_hash": after.get(constants.CAPTURE_FILE_PATTERN.format(i=step.index)),
        "transcript_hash": transcript_digest(step.index, observed.transcript, salt),
        "processes": observed.processes,
        "sampler": observed.sampler, "delta_ms": constants.PROCESS_SAMPLE_MS,
    }


def _transcript_tail(transcript: bytes, lines: int = 8) -> str:
    """The transcript's last lines of the script's own (the capture code's framed lines left out)."""
    own = _own_lines(transcript)
    if not own:
        return ""
    return "; the transcript ends: " + " | ".join(own[-lines:])


def _own_lines(transcript: bytes) -> list[str]:
    return [line for line in transcript.decode("utf-8", errors="replace").splitlines() if line.strip() and not line.startswith(constants.BANNER_OPEN)]


def _written_hint(root: Path, written: Mapping[str, tuple[str | None, str | None]], transcript: bytes) -> str:
    """When the transcript holds nothing of the script's own (a script that sends its output to a
    file with sink() or a redirect), the files the step wrote, newest last, and the end of the
    newest text file among them: where the error went (2026-10-21)."""
    paths = [path for path, (_before, after) in written.items() if after is not None and not path.endswith("/") and (root / path).is_file()]
    if _own_lines(transcript) or not paths:
        return ""
    paths.sort(key=lambda path: (root / path).stat().st_mtime)
    hint = f"; the transcript holds nothing of the script's own, and the step wrote {len(paths)} file(s): {', '.join(paths[-SHOWN_WRITTEN:])}"
    for path in reversed(paths):
        tail = _text_tail(root / path)
        if tail:
            return hint + f"; {path} ends: {tail}"
    return hint


def _text_tail(path: Path, lines: int = 5) -> str:
    """The last lines of a text file, or "" for one that is empty or not text."""
    with path.open("rb") as handle:
        handle.seek(max(0, path.stat().st_size - TEXT_TAIL_BYTES))
        data = handle.read()
    if not data or b"\x00" in data:
        return ""
    text = data.decode("utf-8", errors="replace").rstrip()
    return " | ".join(line for line in text.splitlines() if line.strip())[-TEXT_TAIL_SHOWN:] if text else ""
