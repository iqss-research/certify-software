"""Running a Stata step (schema-v1 capture/loading-line.md, the Stata lines; DRAFT, 2026-11-06).

Stata's batch mode writes its log where it starts and exits with status 0 whatever happened, and
Stata has no hook that runs after a command. So a Stata step starts in the hooks folder, outside the
tree, with the target named by its absolute path: the log lands there, never among the deposited
files; the target's first line loads that folder's copy of the capture file, which changes to the
tree root (CERTIFIED_ROOT) before any author code runs. After the step the log is the transcript,
its ending decides whether the step completed (the error code the run stopped with, else 0), and
the estimation tables it shows become the step's Q records, with the exact records certified_emit
wrote merged in where their marks fall. The re-execution check does the same, through finish_launched.
"""

from __future__ import annotations

import re
import subprocess
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from . import constants
from .audit import without_comment_lines
from .languages import STATA, Language
from .launch import Launched
from .numbers import hexfloat
from .qrecords import q_bytes
from .stata_log import BatchLog, EchoedCommand, EstimationTable, parse_batch_log

NO_LOG_EXIT = 1                       # the status a Stata step that wrote no log gets
# the prefixes an author may put before a command: quietly, capture, noisily, a by: or svy: prefix, a version prefix
COMMAND_PREFIX = re.compile(r"^(?:(?:qui(?:etly)?|cap(?:ture)?|noi(?:sily)?|xi)\s*:?\s+|version\s+\S+\s*:\s*|(?:by|bys|bysort|svy)\b[^:]*:\s*)+", re.IGNORECASE)
# a number as %21x prints it: sign, one leading digit, 13 hex digits, X, a hex exponent with its sign
HEX = re.compile(r"^([+-])([01])\.([0-9a-f]{13})X([+-][0-9a-f]{3})$")
MISSING = "+1.0000000000000X+3ff"     # Stata's missing value, printed with %21x: no number
EMIT_MARK = re.compile(r"^<<certified(?:-nested)?>>" + constants.EMIT_MARK_FORMAT.format(n=r"(\d+)") + r"<</certified(?:-nested)?>>$")


# ---- the launch -------------------------------------------------------------------------------------------

def launch_folder(language: Language, root: Path, hooks_folder: Path) -> Path:
    """Where a step's process starts: the hooks folder for Stata, so its log lands there; the tree root otherwise."""
    return hooks_folder if language is STATA else root


def script_argument(language: Language, root: Path, script: str) -> str:
    """The target as the launch names it: for Stata its absolute path in quotes, since batch Stata splits the argument at spaces."""
    return f'"{root / script}"' if language is STATA else script


def log_path(hooks_folder: Path, script: str) -> Path:
    """Where batch Stata writes the log of a target: the target's name with .log, in the folder it started in."""
    return hooks_folder / (Path(script).stem + ".log")


# ---- after the step ---------------------------------------------------------------------------------------

def finish_step(hooks_folder: Path, root: Path, script: str, index: int, transcript: bytes, exit_code: int,
                timed_out: bool) -> tuple[bytes, int]:
    """After a Stata step: the transcript (what the process printed, then its batch log, taken out of the
    hooks folder), the exit status the log's ending stands for, and the step's capture file written into the
    tree from the log's estimation tables and certified_emit's records. A stop at the cap and a status the
    process itself returned other than 0 (Stata could not start) stand as they are."""
    log = log_path(hooks_folder, script)
    if not log.is_file():
        return transcript + b"\n(Stata wrote no log)\n", (exit_code if timed_out or exit_code != 0 else NO_LOG_EXIT)
    text = log.read_bytes()
    log.unlink()
    parsed = parse_batch_log(text.decode("utf-8", errors="replace"))
    write_capture_file(root, index, script, text.decode("utf-8", errors="replace"), parsed)
    if timed_out or exit_code != 0:
        return transcript + text, exit_code
    if parsed.ended_normally:
        return transcript + text, 0
    return transcript + text, parsed.error_code or NO_LOG_EXIT


def finish_launched(hooks_folder: Path, root: Path, script: str, index: int, launched: Launched) -> Launched:
    """The same for a re-execution's launch record."""
    transcript, exit_code = finish_step(hooks_folder, root, script, index, launched.transcript, launched.exit_code, launched.timed_out)
    return replace(launched, transcript=transcript, exit_code=exit_code)


def write_capture_file(root: Path, index: int, script: str, text: str, parsed: BatchLog) -> None:
    """The step's Q records, from the log and from certified_emit's file, as the capture file at its
    schema path; nothing when the log shows no estimation."""
    records = records_of(text, parsed, emitted_records(root, index), index, script)
    if records:
        path = root / constants.CAPTURE_FILE_PATTERN.format(i=index)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(q_bytes(records))


# ---- the records ------------------------------------------------------------------------------------------

def records_of(text: str, parsed: BatchLog, emitted: dict[int, dict[str, Any]], index: int, script: str) -> list[dict[str, Any]]:
    """One Q record per estimation table the log shows, in log order, with each author-emitted record at
    the line its mark holds; positions count from 0 (q-record.json)."""
    placed: list[tuple[int, dict[str, Any]]] = [(table.line, table_record(table)) for table in parsed.tables]
    for line_number, line in enumerate(text.splitlines()):
        mark = EMIT_MARK.match(line.strip())
        if mark and int(mark.group(1)) in emitted:
            placed.append((line_number, emitted[int(mark.group(1))]))
    placed.sort(key=lambda item: item[0])
    return [{"step": index, "position": position, "script": script, "line": None, "command": body["command"],
             "dependent_variable": body["dependent_variable"], "coefficients": body["coefficients"], "standard_errors": body["standard_errors"],
             "sample_size": body["sample_size"], "author_emitted": body["author_emitted"]} for position, (_line, body) in enumerate(placed)]


def table_record(table: EstimationTable) -> dict[str, Any]:
    """A table's coefficients and standard errors, each number as the log printed it (about seven significant
    digits: `set cformat` allows no wider display), spelled as hex-floats like every captured number."""
    size = table.statistics.get("Number of obs")
    return {"command": command_name(table.command), "dependent_variable": table.dependent or None,
            "coefficients": {row.label: hexfloat(row.coefficient) for row in table.rows if row.coefficient is not None},
            "standard_errors": {row.label: hexfloat(row.std_err) for row in table.rows if row.std_err is not None},
            "sample_size": int(size) if size is not None and float(size).is_integer() else None, "author_emitted": False}


def command_name(command: EchoedCommand | None) -> str | None:
    """The command a table came from, as its echo names it, prefixes such as quietly or by: taken off."""
    if command is None:
        return None
    first = command.text.splitlines()[0].strip() if command.text.strip() else ""
    stripped = COMMAND_PREFIX.sub("", first) or first
    token = stripped.split(None, 1)[0] if stripped else None
    return token.rstrip(",:") or None if token else None


def emitted_records(root: Path, index: int) -> dict[int, dict[str, Any]]:
    """certified_emit's records of the step by their numbers, read from the file Stata wrote in the tree,
    which is then removed (it is not one of the run's outputs)."""
    path = root / constants.EMIT_FILE_PATTERN.format(i=index)
    if not path.is_file():
        return {}
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    path.unlink()
    found: dict[int, dict[str, Any]] = {}
    for line in lines:
        if line.strip():
            number, record = parse_emitted_line(line)
            found[number] = record
    return found


def parse_emitted_line(line: str) -> tuple[int, dict[str, Any]]:
    """One line of the emit file: the record's number, the command, the dependent variable, the sample
    size, then name, coefficient and standard error per coefficient, all tab-separated, the numbers as
    %21x prints them."""
    number, command, dependent, size, *rest = line.rstrip("\r\n").split("\t")
    coefficients: dict[str, str] = {}
    errors: dict[str, str] = {}
    for start in range(0, len(rest) - len(rest) % 3, 3):
        name, coefficient, error = rest[start:start + 3]
        if (spelled := number_from_stata(coefficient)) is not None:
            coefficients[name] = spelled
        if (spelled := number_from_stata(error)) is not None:
            errors[name] = spelled
    return int(number), {"command": command or None, "dependent_variable": dependent or None, "coefficients": coefficients,
                         "standard_errors": errors, "sample_size": int(size) if size.strip().isdigit() else None, "author_emitted": True}


def number_from_stata(text: str) -> str | None:
    """The canonical hex-float spelling of a number Stata printed with %21x (a hexadecimal mantissa and a
    hexadecimal exponent); None for Stata's missing value or anything else."""
    match = HEX.match(text.strip())
    if match is None or text.strip() == MISSING:
        return None
    sign, lead, mantissa, exponent = match.groups()
    power = -1022 if lead == "0" else int(exponent, 16)      # a subnormal prints X-3ff but scales by 2^-1022, as IEEE has it
    try:
        return hexfloat(float.fromhex(f"{sign}0x{lead}.{mantissa}p{power}"))
    except (OverflowError, ValueError):
        return None


# ---- add-on commands: the names the code uses, and where Stata finds them ---------------------------------
# A command line's first word after its prefixes, when it is a name (not a brace, a comment or a number).
COMMAND_WORD = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)")
ADO_VERSION = re.compile(r"^\*!\s*version\s+(\S+)", re.MULTILINE)       # the version line an ado file carries, by convention
ADO_FIRST_LINE = re.compile(r"^\*!\s*(\S.*?)\s*$", re.MULTILINE)            # else the first `*!` line, where authors put "name 3.7.2 9 February 2025" (2026-11-09)
RESOLVE_TIMEOUT_SECONDS = 600
DEPENDENCY_ROUNDS = 5                      # how deep the add-ons an ado file calls are followed (2026-11-09)


def command_names(texts: Iterable[str]) -> set[str]:
    """The command names the do-files use: the first word of each command line, prefixes taken off.
    Built-in commands are among them; resolve_add_ons sorts the add-ons out."""
    names: set[str] = set()
    for text in texts:
        for line in without_comment_lines(text).splitlines():
            stripped = COMMAND_PREFIX.sub("", line.strip())
            match = COMMAND_WORD.match(stripped)
            if match:
                names.add(match.group(1))
    return names


@dataclass(frozen=True)
class AddOn:
    """An add-on command: its ado file, found outside Stata's own BASE and SITE folders."""
    name: str
    path: Path

    @property
    def version(self) -> str | None:
        """The `*! version N` line of the ado file when it has one, else the text of its first `*!`
        line (the convention for an author's own version line), else None."""
        try:
            text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        match = ADO_VERSION.search(text) or ADO_FIRST_LINE.search(text)
        if match is None:
            return None
        version = match.group(1)
        if version.lower().startswith(self.name.lower() + " "):
            version = version[len(self.name) + 1:].strip()               # "xtabond2 3.7.2 9 February 2025" names itself first
        return version or None


def resolve_add_ons_deep(interpreter: str, names: Iterable[str], environment: Mapping[str, str],
                         rounds: int = DEPENDENCY_ROUNDS, timeout_s: float = RESOLVE_TIMEOUT_SECONDS) -> dict[str, AddOn]:
    """The add-ons the names resolve to, and the add-ons their ado files call in turn, `rounds` deep:
    everything a run under this ado-path loads for these commands (acreg brings ranktest, ivreg2 and
    hdfe; the vendoring follows packages the same way). Each round asks Stata once."""
    found: dict[str, AddOn] = {}
    asked: set[str] = set()
    pending = set(names)
    for _round in range(rounds):
        pending -= asked
        if not pending:
            break
        asked |= pending
        answers = resolve_add_ons(interpreter, pending, environment, timeout_s)
        pending = set()
        for name, add_on in answers.items():
            if name in found:
                continue
            found[name] = add_on
            try:
                pending |= command_names([add_on.path.read_text(encoding="utf-8", errors="replace")])
            except OSError:
                pass
    return found


def resolve_add_ons(interpreter: str, names: Iterable[str], environment: Mapping[str, str],
                    timeout_s: float = RESOLVE_TIMEOUT_SECONDS) -> dict[str, AddOn]:
    """Which of the names are add-on commands, as Stata finds them on the ado-path the environment
    gives it: each name with an ado file outside BASE and SITE. A built-in command has no ado file and
    an official one lies in BASE; neither is an add-on. Empty when Stata cannot be asked."""
    wanted = sorted(n for n in set(names) if COMMAND_WORD.fullmatch(n))
    if not wanted:
        return {}
    lines = "\n".join(f"    capture findfile {name}.ado\n    if _rc == 0 file write `fh' \"{name}\" _tab \"`r(fn)'\" _n" for name in wanted)
    do_file = ("quietly {\n    tempname fh\n    file open `fh' using \"certified_resolve.txt\", write text replace\n"
               f"{lines}\n    file write `fh' \"BASE\" _tab \"`c(sysdir_base)'\" _n\n    file write `fh' \"SITE\" _tab \"`c(sysdir_site)'\" _n\n"
               "    file close `fh'\n}\n")
    try:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            (Path(folder) / "certified_resolve.do").write_text(do_file, encoding="utf-8")
            subprocess.run([interpreter, *STATA.flags, '"certified_resolve.do"'], cwd=folder, env=dict(environment), capture_output=True, timeout=timeout_s)
            answer = Path(folder) / "certified_resolve.txt"
            found = [line.split("\t", 1) for line in answer.read_text(encoding="utf-8").splitlines() if "\t" in line] if answer.is_file() else []
    except (OSError, subprocess.TimeoutExpired):
        return {}
    official = tuple(Path(path).resolve() for name, path in found if name in ("BASE", "SITE") and path.strip())
    add_ons: dict[str, AddOn] = {}
    for name, path in found:
        if name in ("BASE", "SITE"):
            continue
        where = Path(path.strip()).resolve()
        if not any(where.is_relative_to(root) for root in official):
            add_ons[name] = AddOn(name, where)
    return add_ons
