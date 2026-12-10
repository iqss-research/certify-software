"""What closing tells the author beyond its refusals (5 October 2026): a number
that moved between the two closure runs by about the time between them, which looks like a clock
reading no later run can reproduce; a step whose worker processes all started from one seed,
whose random streams are identical unless the author's code seeds them apart; and, when the runs
differed, an R script that forks workers under the default generator, which seeds each child at
random (2026-10-21)."""

from __future__ import annotations

import re
from collections.abc import Mapping

from rulebook import constants
from rulebook.audit import as_text, is_capture_code, language_of, without_comment_lines
from rulebook.marks import forked_processes
from rulebook.seeds import step_seed

from rulebook.grading import FileComparison
from .steps import RunOutcome

CLOCK_SHARE = 0.1           # a tenth of the elapsed time, or two seconds, whichever is larger
CLOCK_UNITS = (1, 1000)     # seconds and milliseconds
SHORT_COMMAND = 80          # how much of a leftover process's command line the advice shows
RESEED_MARK = constants.RESEED_LINE_FORMAT.split("{")[0].encode("ascii")      # the start of a re-mapped reseed line on the transcript
# the helper processes Python's multiprocessing starts beside the workers; they draw no random numbers
HELPER_PROCESS = re.compile(r"multiprocessing\.(?:resource_tracker|semaphore_tracker|forkserver)")
# a call that seeds every worker of a step apart in one go (R's parallel streams, Python's seed spawning)
STREAMS_SEEDED_APART = re.compile(r"clusterSetRNGStream|future\.seed|\bseed\s*=\s*TRUE|nextRNG(?:Sub)?Stream|L'Ecuyer-CMRG|SeedSequence|\.spawn\s*\(|registerDoRNG|%dorng%")
# R's forking calls: with the default generator each child is seeded at random (mc.set.seed), so two honest runs differ
FORKING_R_CALLS = re.compile(r"(?<![\w.])(?:mclapply|mcmapply|mcMap|pvec|mcparallel|makeForkCluster)\s*\(")
LECUYER = re.compile(r"L'Ecuyer-CMRG")


def closing_advice(first: RunOutcome, second: RunOutcome, comparisons: Mapping[str, FileComparison],
                   files: Mapping[str, bytes] | None = None) -> list[str]:
    return (clock_like_numbers(first, second, comparisons) + shared_seed_workers(first, files) + leftover_processes(first, second)
            + forked_r_workers_under_the_default_generator(comparisons, files))


def forked_r_workers_under_the_default_generator(comparisons: Mapping[str, FileComparison], files: Mapping[str, bytes] | None = None) -> list[str]:
    """When the two runs differed: each R script of the author's that forks workers (mclapply and
    kin) without naming L'Ecuyer-CMRG streams, whose children R seeds at random."""
    if not files or all(comparison.tier == "T0" for comparison in comparisons.values()):
        return []
    advice = []
    for path in sorted(files):
        if language_of(path) != "R" or is_capture_code(path) or path.startswith(constants.LIBRARY_ROOT):
            continue
        text = as_text(files[path])
        if text is None or LECUYER.search(text):
            continue
        call = FORKING_R_CALLS.search(without_comment_lines(text))
        if call is not None:
            advice.append(f"{path} forks worker processes ({call.group(0).strip()[:-1]}()) under R's default random generator, which seeds each child "
                          "at random, so two honest runs differ; call RNGkind(\"L'Ecuyer-CMRG\") before set.seed() so the workers draw reproducible streams")
    return advice


def leftover_processes(first: RunOutcome, second: RunOutcome) -> list[str]:
    """A step that left processes running when it exited. The program stopped them (steps.py),
    since a reader re-executing the steps one at a time would not have them either."""
    advice = []
    for index in sorted(set(first.leftovers) | set(second.leftovers)):
        records = first.leftovers.get(index) or second.leftovers[index]
        steps = first.steps if index < len(first.steps) else second.steps
        script = steps[index]["script"] if index < len(steps) else f"step {index}"
        commands = sorted({_short_command(record[4]) for record in records})
        count = f"{len(records)} process" if len(records) == 1 else f"{len(records)} processes"
        advice.append(f"{script}: left {count} running after it exited ({'; '.join(commands[:3])}); the program stopped them before the "
                      "next step, as a reader re-executing the steps one at a time would not have them; make the script wait for the work it starts")
    return advice


def _short_command(command_line: str) -> str:
    return command_line if len(command_line) <= SHORT_COMMAND else command_line[:SHORT_COMMAND - 1] + "…"


def clock_like_numbers(first: RunOutcome, second: RunOutcome, comparisons: Mapping[str, FileComparison]) -> list[str]:
    """A file whose largest gap between the two runs is about the time between them."""
    elapsed = second.started_at - first.started_at
    if elapsed <= 0:
        return []
    advice = []
    for path, comparison in comparisons.items():
        if comparison.gaps is None:
            continue
        for gap in (comparison.gaps.relative, comparison.gaps.reported):
            if gap is None or gap.pair is None:
                continue
            moved = abs(gap.pair[1] - gap.pair[0])
            if any(_about(moved, elapsed * unit) for unit in CLOCK_UNITS):
                advice.append(f"{path}: a number moved by {moved:g} between the two practice runs, about the {elapsed} seconds between them; "
                              "it looks like a clock reading, which no later run can reproduce; remove it from the output")
                break
    return advice


def _about(moved: float, expected: float) -> bool:
    return abs(moved - expected) <= max(CLOCK_SHARE * expected, 2.0)


def _launched_workers(run: RunOutcome, step: Mapping[str, object]) -> int:
    """The processes the hook seated with this step's seed, less multiprocessing's helpers."""
    s_i = step_seed(run.seed, step["index"])
    command_lines = {p[0]: p[4] for p in step.get("processes", []) if isinstance(p, list) and len(p) >= 5}
    return sum(1 for pid, _parent, seated in run.hook_records
               if seated == s_i and not HELPER_PROCESS.search(str(command_lines.get(pid, ""))))


def shared_seed_workers(run: RunOutcome, files: Mapping[str, bytes] | None = None) -> list[str]:
    """A step with two or more worker processes, launched (each seated with the step's seed by
    the hook) or forked (each inheriting the parent's state), when nothing shows that they were
    seeded apart: fewer reseed lines on the transcript than workers, and no call in the script
    that seeds a whole set of streams at once."""
    advice = []
    for step in run.steps:
        workers = _launched_workers(run, step) + len(forked_processes(step.get("processes", [])))
        if workers < 2:
            continue
        reseeds = run.transcripts.get(step["index"], b"").count(RESEED_MARK)
        script = (files or {}).get(step["script"], b"").decode("utf-8", errors="replace")
        if reseeds >= workers or STREAMS_SEEDED_APART.search(script):
            continue
        advice.append(f"step {step['index']} ({step['script']}) ran {workers} worker processes that all started from the step's seed, and the "
                      f"transcript shows {reseeds} reseed line(s); if they draw random numbers side by side without seeding themselves "
                      "apart, their streams are identical and the results are wrong with or without certification")
    return advice
