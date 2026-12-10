"""The spot-checks after a run (paper S3.2, 12 October 2026): the sampled items of each declared
item computation recomputed by the declared script in a fresh temporary copy of P*, under the
frozen settings and the declared seed, and compared with the saved file field by field; and the
sampled requests of the service recording re-sent to the live service with the author's
credential, supplied now and never recorded, their fresh responses counted as equal or
unanswered. The closure runs check the item computations under s0 and send no live request;
the certified run does both under s. The spot-check is not a step: it runs after the final
manifest and writes nothing into the run's tree.

The declared seed is seated the way an author seats one (random.seed and numpy.random.seed in
Python, set.seed in R), and the script then runs as itself: no capture code, no masks, since
the saved results were computed before closing, outside any run of this program.
"""

from __future__ import annotations

import base64
import json
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rulebook import constants
from rulebook.hashing import spot_responses_digest, spot_results_digest
from rulebook.held import HeldFiles
from rulebook.isolation import isolate
from rulebook.languages import Language, interpreter_for, language_of
from rulebook.launch import HOST, Runner, start_step, wait_step
from rulebook.scratch import write_tree
from rulebook.settings import step_environment
from rulebook.spot import (Call, ItemComputation, SpotError, compare_item, item_computations, parse_recording, responses_equal, sample,
                           saved_items)

ITEM_SCRIPT_TIMEOUT_S = 3600
LIVE_TIMEOUT_S = 120
RESULTS_FILE = "items-out.jsonl"
SEAT_PYTHON = (
    "import os, random, runpy, sys\n"
    "seed = int(os.environ['CERTIFIED_SEED'])\n"
    "random.seed(seed)\n"
    "try:\n    import numpy\n    numpy.random.seed(seed)\nexcept ImportError:\n    pass\n"
    "sys.argv = sys.argv[1:]\n"
    "sys.path.insert(0, os.path.dirname(os.path.abspath(sys.argv[0])))\n"
    "runpy.run_path(sys.argv[0], run_name='__main__')\n"
)
SEAT_R = "set.seed(as.integer(Sys.getenv('CERTIFIED_SEED'))); source({script}, echo = FALSE)"

Credential = tuple[str, str]                      # one request header: its name and value
Sender = Callable[[Call, Credential | None], tuple[int, bytes]]


@dataclass
class ItemCheck:
    declaration: ItemComputation
    index: int
    count: int
    sampled: list[str]
    equal: int
    results: bytes                                            # the recomputed results, one JSON object per line, in sampled order
    differing: list[tuple[str, list[str]]] = field(default_factory=list)   # (item, the fields that differ)

    def record(self, salt: bytes | None) -> dict[str, Any]:
        d = self.declaration
        return {"saved_file": d.saved_file, "script": d.script, "item_field": d.item_field, "count": self.count,
                "sampled": list(self.sampled), "equal": self.equal, "results_hash": spot_results_digest(self.index, self.results, salt)}


@dataclass
class ServiceCheck:
    index: int
    count: int
    sampled: list[int]
    equal: int
    unanswered: int
    skipped: bool
    responses: bytes | None                                   # the fresh responses, one JSON object per line, in sampled order

    def record(self, salt: bytes | None) -> dict[str, Any]:
        return {"recording": constants.SERVICE_RECORDING_PATH, "count": self.count, "sampled": list(self.sampled), "equal": self.equal,
                "unanswered": self.unanswered, "skipped": self.skipped,
                "responses_hash": spot_responses_digest(self.index, self.responses, salt) if self.responses is not None else None}


# ---- item computations ------------------------------------------------------------------------------------

def check_items(files: Mapping[str, bytes], seed: int, *, interpreters: Mapping[str, str], scratch_parent: Path,
                fetched: Mapping[str, bytes] | None = None, held: HeldFiles | None = None, runner: Runner = HOST) -> list[ItemCheck]:
    """Every declared item computation checked over its sample drawn from `seed`. SpotError names
    a script that could not run; a result that does not reproduce is in `differing`."""
    checks = []
    for index, declaration in enumerate(item_computations(files)):
        rows = saved_items(files[declaration.saved_file], declaration.saved_file, declaration.item_field)
        drawn = sample(len(rows), seed)
        identifiers = [str(rows[i][declaration.item_field]) for i in drawn]
        results = _recompute(files, declaration, identifiers, interpreters, scratch_parent, fetched or {}, held or HeldFiles(), runner)
        differing = []
        for i, result in zip(drawn, results):
            fields = compare_item(rows[i], result)
            if fields:
                differing.append((str(rows[i][declaration.item_field]), fields))
        data = b"".join(json.dumps(r, sort_keys=True, ensure_ascii=True).encode("ascii") + b"\n" for r in results)
        checks.append(ItemCheck(declaration, index, len(rows), identifiers, len(results) - len(differing), data, differing))
    return checks


def item_refusals(checks: Sequence[ItemCheck]) -> list[str]:
    """The stop a mismatch means (paper S3.2), named by script, item and field."""
    return [f"(spot) the item computation {c.declaration.script} did not reproduce item {item!r} of {c.declaration.saved_file} "
            f"(fields {', '.join(fields)})" for c in checks for item, fields in c.differing]


SEAT_STATA = "local s : environment CERTIFIED_SEED\nset seed `s\'\ndo {script}\n"     # a wrapper do-file outside the tree: batch Stata takes one file


def item_command(language: Language, interpreter: str, script: str, folder: Path | None = None) -> list[str]:
    """The declared script run under the declared seed, seated as an author seats one; Stata's wrapper
    is written into `folder` (the isolation folder, outside the tree)."""
    if language.name == "python":
        return [interpreter, *language.flags, "-c", SEAT_PYTHON, script]
    if language.name == "R":
        return [interpreter, *language.flags, "-e", SEAT_R.format(script=json.dumps(script))]
    if language.name == "stata" and folder is not None:
        wrapper = folder / "certified_item.do"
        wrapper.write_text(SEAT_STATA.format(script=json.dumps(script)), encoding="utf-8")
        return [interpreter, *language.flags, f'"{wrapper}"']
    raise SpotError(f"the item script {script} is of a language this program cannot run for a spot-check")


def _recompute(files: Mapping[str, bytes], declaration: ItemComputation, identifiers: list[str], interpreters: Mapping[str, str],
               scratch_parent: Path, fetched: Mapping[str, bytes], held: HeldFiles, runner: Runner) -> list[dict[str, Any]]:
    language = language_of(declaration.script)
    if language is None or not language.runnable:
        raise SpotError(f"the item script {declaration.script} is not of a language this program runs")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True, dir=scratch_parent, prefix="certified-spot-") as scratch, \
         tempfile.TemporaryDirectory(ignore_cleanup_errors=True, dir=scratch_parent, prefix="certified-spot-isolation-") as isolation_folder:
        isolation = isolate(Path(isolation_folder), runner)       # the item script runs as a step does: the tree's libraries, no network
        interpreter = interpreter_for(language, interpreters)
        command = item_command(language, isolation.interpreter(language, interpreter), declaration.script, isolation.folder)
        root = Path(scratch)
        write_tree(root, {**files, **fetched, **held.files})
        out = root / ".certified" / RESULTS_FILE
        out.parent.mkdir(parents=True, exist_ok=True)
        environment = step_environment(declaration.seed, 0, root)
        environment[constants.ITEMS_ENV_VAR] = json.dumps(identifiers)
        environment[constants.ITEMS_OUT_ENV_VAR] = str(out)
        command, environment = isolation.wrap(language, interpreter, command, environment)
        launch = runner.wrap(command, root, environment, [isolation.folder])
        process = start_step(launch.argv, root, launch.environment)
        waited = wait_step(process, ITEM_SCRIPT_TIMEOUT_S)
        transcript, timed_out = waited.transcript, waited.timed_out
        if timed_out:
            runner.stop(launch)
            raise SpotError(f"the item script {declaration.script} ran out of time")
        if process.returncode != 0:
            raise SpotError(f"the item script {declaration.script} failed with exit code {process.returncode}: "
                            f"{transcript.decode('utf-8', errors='replace')[-400:]}")
        if not out.is_file():
            raise SpotError(f"the item script {declaration.script} wrote nothing to {constants.ITEMS_OUT_ENV_VAR}")
        try:
            results = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines() if line.strip()]
        except ValueError as exc:
            raise SpotError(f"the item script {declaration.script} wrote a line that is not JSON: {exc}") from exc
    if len(results) != len(identifiers) or not all(isinstance(r, dict) for r in results):
        raise SpotError(f"the item script {declaration.script} wrote {len(results)} result(s) for {len(identifiers)} item(s); "
                        "one JSON object per item, in order")
    return results


# ---- the service recording ----------------------------------------------------------------------------------

def check_services(files: Mapping[str, bytes], seed: int, credential: Credential | None, *, skip: bool,
                   send: Sender | None = None) -> list[ServiceCheck]:
    """The sampled requests of the service recording re-sent live (paper S3.2), unless skipped for a
    restricted deposit or held files; the fresh responses counted as equal after normalization, or
    unanswered. `credential` is one header the author supplied now; it is never written anywhere."""
    raw = files.get(constants.SERVICE_RECORDING_PATH)
    if raw is None:
        return []
    calls = parse_recording(raw)
    drawn = sample(len(calls), seed)
    if skip:
        return [ServiceCheck(0, len(calls), drawn, 0, 0, True, None)]
    send = send or send_live
    lines, equal, unanswered = [], 0, 0
    for i in drawn:
        call = calls[i]
        try:
            status, body = send(call, credential)
        except Exception as exc:                     # noqa: BLE001 -- a request that returns no answer is counted, never a stop
            unanswered += 1
            lines.append({"index": i, "answered": False, "error": str(exc)[:200]})
            continue
        same = status == call.status and responses_equal(call, body)
        equal += int(same)
        lines.append({"index": i, "answered": True, "status": status, "equal": same, "body_b64": base64.b64encode(body).decode("ascii")})
    data = b"".join(json.dumps(line, sort_keys=True, ensure_ascii=True).encode("ascii") + b"\n" for line in lines)
    return [ServiceCheck(0, len(calls), drawn, equal, unanswered, False, data)]


def send_live(call: Call, credential: Credential | None) -> tuple[int, bytes]:
    headers = dict(call.request_headers)
    if credential is not None:
        headers[credential[0]] = credential[1]
    request = urllib.request.Request(call.url, data=call.request_body or None, headers=headers, method=call.method)
    try:
        with urllib.request.urlopen(request, timeout=LIVE_TIMEOUT_S) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


# ---- the record and the blobs -----------------------------------------------------------------------------

def spot_record(items: Sequence[ItemCheck], services: Sequence[ServiceCheck], salt: bytes | None) -> dict[str, Any] | None:
    """rho's spot_check: null when there is nothing to check."""
    if not items and not services:
        return None
    return {"items": [c.record(salt) for c in items], "services": [c.record(salt) for c in services]}


def spot_blobs(items: Sequence[ItemCheck], services: Sequence[ServiceCheck], salt: bytes | None) -> dict[str, bytes]:
    """The evidence set's blobs: the recomputed results and the fresh responses, under their names."""
    blobs = {spot_results_digest(c.index, c.results, salt): c.results for c in items}
    blobs.update({spot_responses_digest(c.index, c.responses, salt): c.responses for c in services if c.responses is not None})
    return blobs
