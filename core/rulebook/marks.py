"""The exception mark (paper 3.6): the schema's function of the tier, the audit's reseed record and
the process observations, written as the marks that hold, in schema order (certificate.json).

disclosed-T2: the closure runs reached T2 and the author took the disclosed route.
unmasked-reseed: the audit lists a reseed line in a form the capture code could not re-map, inside
code the run executes (audit-patterns/README.md: the forms unmasked, macro and in_program count),
or author code the run executes names a seed setting or a variable that carries the hook (the
form setting_read; the paper's S2.3 says such code marks the certificate and names no mark; this
one was chosen by meaning, 2026-10-05).
unhooked-process: the run launched a process the startup hook could not reach (schema
constants.json unhooked_process_mark). The part a reader recomputes today: every observed process
whose executable is a hooked interpreter, other than the step's own, has a hook record naming the
step's seed. The other exemptions (a text file the audit read, an artifact-manifest entry with a
registry digest, a file under a runtime root in the capsule) wait for the artifact manifest.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from typing import Any

from . import constants
from .seeds import step_seed
from .spellings import CURRENT, Spellings

DISCLOSED_T2, UNMASKED_RESEED, UNHOOKED_PROCESS = constants.EXCEPTION_MARKS
RECOMPUTED_MARKS = (DISCLOSED_T2, UNMASKED_RESEED)      # the marks a reader derives from the tier and the reseed record
UNMASKED_FORMS = ("unmasked", "macro", "in_program", "setting_read")
HOOKED_INTERPRETER = re.compile(r"(?:^|[/\\])(?:Rscript|Rterm|R|python(?:\d+(?:\.\d+)?)?|stata(?:-mp|-se|-be)?|Stata(?:MP|SE|BE)?(?:-64)?)(?:\.exe)?$")   # Stata since 2026-11-06 (constants.json hooked interpreters)     # Rterm: Windows's R session, which Rscript.exe starts as a child (2026-10-19)


def exception_marks_in_order(marks: Iterable[str]) -> list[str]:
    """The exception-mark array: the marks that hold, in schema order, empty when none."""
    held = set(marks)
    return [m for m in constants.EXCEPTION_MARKS if m in held]


def reseed_form(entry: object) -> str | None:
    """The form of one reseed line: version 1 spells a line [path, line, form]; the earlier
    implementation's record carries a `form` key."""
    if isinstance(entry, Mapping):
        form = entry.get("form")
    elif isinstance(entry, (list, tuple)) and len(entry) == 3:
        form = entry[2]
    else:
        form = None
    return form if isinstance(form, str) else None


def marks_from_tier_and_reseeds(tier: str, reseeds: Iterable[object]) -> set[str]:
    """The two marks a reader can derive from the tier and the audit's reseed record."""
    marks: set[str] = set()
    if tier == "T2":
        marks.add(DISCLOSED_T2)
    if any(reseed_form(entry) in UNMASKED_FORMS for entry in reseeds):
        marks.add(UNMASKED_RESEED)
    return marks


# ---- the unhooked-process mark: hooked interpreters against the hook records ---------------------------

def hook_records_from_bytes(data: bytes) -> list[list[int]] | None:
    """The hook-record file parsed: one [pid, parent pid, seated seed] per line; None when a line is
    not of that form."""
    records: list[list[int]] = []
    for line in data.decode("ascii", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            return None
        if not (isinstance(record, list) and len(record) == 3 and all(isinstance(v, int) and not isinstance(v, bool) for v in record)):
            return None
        records.append(record)
    return records


def unhooked_interpreters(steps: Iterable[Mapping[str, Any]], records: Iterable[Iterable[int]], run_seed: int,
                          spellings: Spellings = CURRENT) -> list[tuple[int, int]]:
    """(step index, pid) of every observed process whose executable is a hooked interpreter, other
    than the step's own process, that neither has a hook record naming the step's seed s_i nor is
    a fork of a hooked process. A fork, a process with the same executable and command line as its
    hooked parent, ran no startup and so wrote no record, but it inherits its parent's seated and
    masked state: R's mclapply and Python's fork start method work this way (5 October
    2026). An interpreter asked only for its version or its help ran no code
    and is exempt under the spellings since 2026-10-22 (parallelly asks `Rscript --version` while
    it sets up workers, and whether the sampler caught it decided the mark)."""
    seated = {(record[0], record[2]) for record in records}
    unhooked: list[tuple[int, int]] = []
    for step in steps:
        processes = [p for p in step.get("processes", []) if isinstance(p, list) and len(p) >= 3]
        by_pid = {p[0]: p for p in processes}
        s_i = step_seed(run_seed, step["index"])
        # the step's own process (its parent is outside the observed tree) and every recorded process
        hooked = {pid for pid, p in by_pid.items() if p[1] not in by_pid or (pid, s_i) in seated}
        hooked |= forks_of(hooked, processes)
        hooked |= launched_continuations(hooked, processes)
        hooked |= launchers_of(hooked, processes)
        for process in processes:
            pid, _ppid, exe = process[0], process[1], process[2]
            if isinstance(exe, str) and HOOKED_INTERPRETER.search(exe) and pid not in hooked:
                if spellings.has("version-call-exempt") and is_information_call(process):
                    continue
                unhooked.append((step["index"], pid))
    return unhooked


INFORMATION_FLAGS = ("--version", "-V", "--help", "-h", "-version")


def is_information_call(process: list[Any]) -> bool:
    """An interpreter invoked with nothing but a flag that prints its version or its help and exits."""
    if len(process) < 5 or not isinstance(process[4], str) or not isinstance(process[2], str):
        return False
    return _arguments(process[4], process[2]).strip() in INFORMATION_FLAGS


def is_fork(process: list[Any], parent: list[Any] | None) -> bool:
    """A process that ran no startup of its own: the same executable and command line as its
    parent (an observed-process record is [pid, ppid, exe, H_exe, cmdline, first, last])."""
    return parent is not None and len(process) >= 5 and len(parent) >= 5 and process[2] == parent[2] and process[4] == parent[4]


def forked_processes(processes: Iterable[list[Any]]) -> list[int]:
    """The pids of the observed processes that are forks of another observed process."""
    listed = [p for p in processes if isinstance(p, list) and len(p) >= 3]
    by_pid = {p[0]: p for p in listed}
    return [p[0] for p in listed if is_fork(p, by_pid.get(p[1]))]


def is_launch_of(parent: list[Any], child: list[Any]) -> bool:
    """A launcher that started the interpreter as a child rather than replacing itself, so the
    parent ran no code of its own (Windows, 2026-10-19): a virtual environment's python.exe, which
    starts the base interpreter with its own arguments, and Rscript.exe, which starts Rterm.exe."""
    if len(parent) < 5 or len(child) < 5:
        return False
    if _arguments(child[4], child[2]) == _arguments(parent[4], parent[2]):
        return True
    return _stem(parent[2]) in ("rscript", "r") and _stem(child[2]) in ("rterm", "r")


SHELLS = ("cmd", "sh", "bash", "dash", "zsh", "ksh")      # a shell that only relays a launch is looked through (Windows's Rscript starts Rterm via cmd.exe)


def _launching_parent(process: list[Any], by_pid: dict[int, list[Any]]) -> list[Any] | None:
    """The nearest ancestor that is not a shell: the process that in fact launched this one."""
    seen: set[int] = set()
    parent = by_pid.get(process[1])
    while parent is not None and _stem(parent[2]) in SHELLS and parent[0] not in seen:
        seen.add(parent[0])
        parent = by_pid.get(parent[1])
    return parent


def _arguments(command_line: str, exe: str) -> str:
    """The command line after the program: the executable's path stripped when the line starts with
    it (quoted or not), else the first word."""
    for prefix in (f'"{exe}"', exe):
        if exe and command_line.startswith(prefix):
            return command_line[len(prefix):].strip()
    return command_line.split(None, 1)[1].strip() if " " in command_line.strip() else ""


def _stem(exe: str) -> str:
    return re.split(r"[/\\]", exe)[-1].lower().removesuffix(".exe") if isinstance(exe, str) else ""


def launched_continuations(hooked: set[int], processes: list[list[Any]]) -> set[int]:
    """The interpreters a hooked launcher started as its own continuation (Windows: the base python.exe
    behind a virtual environment's, Rterm.exe behind Rscript.exe): the step's own process goes on in
    them, so they are as hooked as it is, directly or through further launchers."""
    by_pid = {p[0]: p for p in processes}
    continued: set[int] = set()
    grown = True
    while grown:
        grown = False
        for pid, process in by_pid.items():
            parent = _launching_parent(process, by_pid)
            if pid in hooked or pid in continued or parent is None or (parent[0] not in hooked and parent[0] not in continued):
                continue
            if is_launch_of(parent, process):
                continued.add(pid)
                grown = True
    return continued


def launchers_of(hooked: set[int], processes: list[list[Any]]) -> set[int]:
    """The processes that only launched a hooked process as a child, directly or through other launchers."""
    by_pid = {p[0]: p for p in processes}
    launchers: set[int] = set()
    grown = True
    while grown:
        grown = False
        for pid, process in by_pid.items():
            if pid in hooked or pid in launchers:
                continue
            if any((launcher := _launching_parent(child, by_pid)) is not None and launcher[0] == pid and (child[0] in hooked or child[0] in launchers)
                   and is_launch_of(process, child) for child in processes):
                launchers.add(pid)
                grown = True
    return launchers


def forks_of(hooked: set[int], processes: list[list[Any]]) -> set[int]:
    """The processes forked, directly or through other forks, from one of the hooked processes."""
    by_pid = {p[0]: p for p in processes}
    forks: set[int] = set()
    grown = True
    while grown:
        grown = False
        for pid, process in by_pid.items():
            if pid in hooked or pid in forks:
                continue
            if (process[1] in hooked or process[1] in forks) and is_fork(process, by_pid.get(process[1])):
                forks.add(pid)
                grown = True
    return forks
