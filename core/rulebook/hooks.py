"""The startup hooks: the loading line's duties for any process a step launches (schema-v1
capture/loading-line.md, duty 8; constants.json hook_record).

Written afresh for every run, outside the tree, with the run's seed, their folder and their record
file baked in, so a child cannot be started under another seed: an R profile (R_PROFILE_USER) and
a Python site hook (sitecustomize on PYTHONPATH), each beside a copy of the language's capture
file. In the step's own process a hook does nothing: the target's loading line has the duties and
sets CERTIFIED_DEPTH. In a process the step launches, CERTIFIED_DEPTH is present, so the hook
seats the caller's s_i, masks, captures, prints its banner framed as nested, and appends one record
[pid, parent pid, seated seed] to the record file (R writes 0 for the parent pid, which base R
cannot name). Stata's hook is a profile.do in the same folder, which every Stata the run starts finds
through the ado-path (S_ADO names the folder first; 2026-11-06); it loads the capture file, which
seats s_i from CERTIFIED_STEP_SEED, and it notes the process with the parent pid of a shell it starts
(0 on Windows). Stata cannot pass CERTIFIED_DEPTH on, so a Stata process a Stata step launches runs
without the hook's duties; one an R or Python step launches gets them. Beside the hooks sits the seed
helper certified_seed.py, the rule book's seed arithmetic in a file Stata runs through `shell` with
the certifying program's Python, for certified_seed k (derive(s, k)).
"""

from __future__ import annotations

import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from . import constants

RECORDS_NAME = "hook-records.jsonl"
# What a launched process prints when it was started outside any step (no CERTIFIED_STEP).
UNSEEDED_LINE = constants.NESTED_BANNER_OPEN + "unseeded" + constants.NESTED_BANNER_CLOSE + "\n"
PYTHON_HOOK_NAME = "sitecustomize.py"
R_HOOK_NAME = "Rprofile.R"
STATA_HOOK_NAME = "profile.do"
SEED_HELPER_NAME = "certified_seed.py"

PYTHON_HOOK = '''# The startup hook of one certified run (schema-v1 capture/loading-line.md, duty 8), written by the
# author's program with the run's seed, this folder and the record file baked in. In the step's own
# process it does nothing: the target's loading line has the duties. In a process the step launches
# it repeats them, frames its banner as nested, and notes the process. Not one of the deposited files.
import os as _os
import sys as _sys
_SEED, _FOLDER, _RECORDS = __SEED__, __FOLDER__, __RECORDS__
if _os.environ.get(__DEPTH__):
    if _os.environ.get("CERTIFIED_STEP"):
        _os.environ["CERTIFIED_SEED"] = _SEED
        import importlib.util as _util
        _spec = _util.spec_from_file_location("certified_capture", _os.path.join(_FOLDER, "certified_capture.py"))
        _module = _util.module_from_spec(_spec)
        _sys.modules["certified_capture"] = _module
        _spec.loader.exec_module(_module)
        _seated = _module.step_seed(int(_SEED), int(_os.environ["CERTIFIED_STEP"]))
        with open(_RECORDS, "a", encoding="ascii") as _handle:
            _handle.write("[%d, %d, %d]\\n" % (_os.getpid(), _os.getppid(), _seated))
    else:
        _sys.stdout.write(__UNSEEDED__)
        _sys.stdout.flush()
'''

R_HOOK = '''# The startup hook of one certified run (schema-v1 capture/loading-line.md, duty 8), written by the
# author's program with the run's seed, this folder and the record file baked in. In the step's own
# process it does nothing: the target's loading line has the duties. In a process the step launches
# it repeats them, frames its banner as nested, and notes the process. Not one of the deposited files.
local({
  if (nzchar(Sys.getenv(__DEPTH__))) {
    if (nzchar(Sys.getenv("CERTIFIED_STEP"))) {
      Sys.setenv(CERTIFIED_SEED = __SEED__)
      source(file.path(__FOLDER__, "certified_capture.R"))
      s_i <- .certified$step_seed(as.numeric(__SEED__), as.numeric(Sys.getenv("CERTIFIED_STEP")))
      cat(sprintf("[%d, 0, %.0f]\\n", Sys.getpid(), s_i), file = __RECORDS__, append = TRUE)
    } else {
      cat(__UNSEEDED__)
    }
  }
})
'''


STATA_HOOK = '''* The startup hook of one certified run (schema-v1 capture/loading-line.md, duty 8), written by the
* certifying program with this folder and the record file baked in, and found by every Stata the run
* starts through the ado-path (S_ADO names this folder first). In the step's own process it does
* nothing: the target's loading line has the duties. In a process an R or Python step launches it
* loads the capture file, which seats the seed and frames its banner as nested, and it notes the
* process. A startup file runs with its output off, so the capture file is loaded noisily, outside
* any quiet block of this file: the banner must print. Not one of the deposited files.
local certified_depth : environment __DEPTH__
local certified_step : environment CERTIFIED_STEP
if "`certified_depth'" != "" {
    if "`certified_step'" != "" {
        noisily do "__FOLDER__/certified_capture.do"
        quietly {
            local seated : environment CERTIFIED_STEP_SEED
            local pid 0
            if "`c(os)'" != "Windows" {
                tempfile out
                shell echo \\$PPID > "`out'"
                tempname fh
                capture file open `fh' using "`out'", read text
                if _rc == 0 {
                    file read `fh' line
                    file close `fh'
                    if regexm("`line'", "^[0-9]+$") local pid `line'
                }
            }
            tempname fh
            file open `fh' using "__RECORDS__", write text append
            file write `fh' "[`pid', 0, `seated']" _n
            file close `fh'
        }
    }
    else noisily display "__UNSEEDED__"
}
'''

SEED_HELPER = '''"""The rule book's seed arithmetic (hashing.md) in a file of its own, which Stata runs through `shell`
with the certifying program's Python: s_i for a step, derive(s, k) for certified_seed k. Written into
the hooks folder for one run, with the record file baked in: each call notes itself there as a process
run under the step's seed (it runs no author code), so the sampler's sight of it earns no unhooked-process
mark. Not one of the deposited files."""
import hashlib
import os
import re
import struct
import sys

SEED_MAX = 2**31 - 1
RECORDS = __RECORDS__


def reduce_to_seed(digest):
    return 1 + (int.from_bytes(digest[:8], "big") % SEED_MAX)


def step_seed(s, i):
    return reduce_to_seed(hashlib.sha256(b"certified-step-v1|" + struct.pack(">Q", s) + struct.pack(">Q", i)).digest())


def reseed(s, printed):
    """derive(s, k) for the request as the reseed line prints it: BE64 of a whole number from 0 to 2^64 - 1,
    else the SHA-256 of the spelling (seeds.reseed_from_record)."""
    whole = re.fullmatch(r"(?:0|[1-9][0-9]*)", printed) is not None and int(printed) < 2**64
    tail = struct.pack(">Q", int(printed)) if whole else hashlib.sha256(printed.encode("utf-8")).digest()
    return reduce_to_seed(hashlib.sha256(b"certified-reseed-v1|" + struct.pack(">Q", s) + tail).digest())


def note_this_process(s):
    """One hook record, [pid, parent pid, s_i], when the call is made inside a step."""
    step = os.environ.get("CERTIFIED_STEP")
    if step and RECORDS:
        try:
            with open(RECORDS, "a", encoding="ascii") as handle:
                handle.write("[%d, %d, %d]\\n" % (os.getpid(), os.getppid(), step_seed(s, int(step))))
        except (OSError, ValueError):
            pass


if __name__ == "__main__":
    what, s, k = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    note_this_process(s)
    print(step_seed(s, int(k)) if what == "step" else reseed(s, k))
'''


@dataclass(frozen=True)
class Hooks:
    folder: Path
    records: Path

    @property
    def r_profile(self) -> Path:
        return self.folder / R_HOOK_NAME

    @property
    def stata_profile(self) -> Path:
        return self.folder / STATA_HOOK_NAME

    @property
    def seed_helper(self) -> Path:
        return self.folder / SEED_HELPER_NAME


def write_hooks(folder: Path, run_seed: int, capture_files: Mapping[str, bytes]) -> Hooks:
    """The two hooks and the capture files they load, written into `folder` (outside the tree).
    The capture files come as bytes by name (`certified_capture.py`, `certified_capture.R`): the
    author's program passes its canonical copies, the checker the deposited tree's."""
    folder.mkdir(parents=True, exist_ok=True)
    records = folder / RECORDS_NAME
    for name, data in capture_files.items():
        (folder / name).write_bytes(data)
    fill = {"__SEED__": json.dumps(str(run_seed)), "__FOLDER__": json.dumps(str(folder)), "__RECORDS__": json.dumps(str(records)),
            "__DEPTH__": json.dumps(constants.NESTED_DEPTH_ENV_VAR), "__UNSEEDED__": json.dumps(UNSEEDED_LINE)}
    for name, template in ((PYTHON_HOOK_NAME, PYTHON_HOOK), (R_HOOK_NAME, R_HOOK)):
        text = template
        for placeholder, value in fill.items():
            text = text.replace(placeholder, value)
        (folder / name).write_text(text, encoding="utf-8")
    stata_fill = {"__FOLDER__": str(folder), "__RECORDS__": str(records), "__DEPTH__": constants.NESTED_DEPTH_ENV_VAR,
                  "__UNSEEDED__": UNSEEDED_LINE.rstrip("\n")}                         # Stata strings: the paths as they are, no JSON escapes
    text = STATA_HOOK
    for placeholder, value in stata_fill.items():
        text = text.replace(placeholder, value)
    (folder / STATA_HOOK_NAME).write_text(text, encoding="utf-8")
    (folder / SEED_HELPER_NAME).write_text(SEED_HELPER.replace("__RECORDS__", json.dumps(str(records))), encoding="utf-8")
    records.touch()
    return Hooks(folder, records)


def hook_environment(hooks: Hooks) -> dict[str, str]:
    """The settings that make every launched R process read the hook, and that Stata's certified_seed
    needs (the seed helper and the Python that runs it); Python reads its hook from PYTHONPATH, and
    Stata its profile from the ado-path, which the step environment builds with the hooks' folder first."""
    return {"R_PROFILE_USER": str(hooks.r_profile), constants.SEED_HELPER_ENV_VAR: str(hooks.seed_helper),
            constants.PYTHON_ENV_VAR: sys.executable}


def read_records(hooks: Hooks) -> list[list[int]]:
    """The processes the hooks seated during the run: [pid, parent pid, seated seed], in order of appearance."""
    if not hooks.records.is_file():
        return []
    return [json.loads(line) for line in hooks.records.read_text(encoding="ascii").splitlines() if line.strip()]
