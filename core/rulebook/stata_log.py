"""Reading a Stata batch log: the commands it echoes, the estimation tables it prints, and how the run ended.

Stata has no hook that runs after a command, so the rule book reads the run's own log (capture/README.md,
loading-line duty 4 for Stata). A batch run (`stata -b do file.do`) writes `file.log`: every command echoed
after ". " (continuations after "> ", the lines of a block numbered), each estimation's header statistics
followed by its coefficient table, and at the end either "end of do-file" alone or an error code such as
"r(601);". This module turns that text into plain records; writing Q records out of them is the capture
layer's job. Only what the log shows can be read: an estimation run under `quietly` leaves no table."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

ECHO = re.compile(r"^\. (.*)$")                       # a command echoed by the do-file
CONTINUATION = re.compile(r"^> (.*)$")                # a command continued on the next line
BLOCK_LINE = re.compile(r"^\s+\d+\.\s(.*)$")          # a numbered line inside a block (loops, programs)
FULL_RULE = re.compile(r"^-{10,}$")                   # a line of dashes: a table's top or bottom
COLUMN_RULE = re.compile(r"^-+\+-+$")                 # the dashes-plus-dashes line under a header
BY_GROUP = re.compile(r"^-> (.+)$")                   # the group header printed by a `by:` prefix
OPERATOR_ONE = re.compile(r"([LFDS])1(?=[LFDS.])")     # a time-series operator's lag of one, which e(b) leaves out: L1. is L.
END_OF_FILE = "end of do-file"
ERROR_CODE = re.compile(r"^r\((\d+)\);$")
NUMBER = re.compile(r"^[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?$")
NOTE = re.compile(r"^\((omitted|empty|base|base outcome|constrained|not estimable)\)$")
# a label starts with a letter, never holds two spaces in a row (two spaces separate the columns of a header),
# and ends before "=" and a number that two spaces or the line end follow
STATISTIC = re.compile(r"(?:^|\s{2,})([A-Za-z](?:[^=|\s]|\s(?!\s))*?)\s*=\s*([-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?)(?=\s{2,}|\s*$)")
ITERATION_LINES = ("Iteration ", "Grid node ", "Refining ", "Fitting ", "Rescale")
STANDARD_ERROR_MARK = "td. err."                      # "Std. err." or "std. err.": the mark of a coefficient table


@dataclass
class EchoedCommand:
    line: int                                         # the index of the ". " line in the log
    text: str                                         # the command, continuation and block lines joined


@dataclass
class CoefficientRow:
    name: str
    equation: str | None = None                       # the equation of a multi-equation model
    group: str | None = None                          # the factor variable of a level row
    coefficient: float | None = None
    std_err: float | None = None
    values: list[float] = field(default_factory=list) # every number of the row, in order
    note: str | None = None                           # "omitted", "base outcome" and kin

    @property
    def label(self) -> str:
        """The row's name as Stata spells it in e(b): `2.rep78` for a level, `L.y` for a lag (the table
        prints `L1.` under `y`), `price:mpg` in an equation."""
        if self.group and self.name.endswith("."):
            name = OPERATOR_ONE.sub(r"\1", self.name) + self.group       # L1. -> L., L1D1. -> LD.; L2. stays (2026-11-09)
        else:
            name = f"{self.name}.{self.group}" if self.group else self.name
        return f"{self.equation}:{name}" if self.equation else name


@dataclass
class EstimationTable:
    line: int                                         # the index of the table's top rule
    command: EchoedCommand | None                     # the last command echoed before the table
    by_group: str | None                              # "foreign = Domestic" under a `by:` prefix
    dependent: str                                    # the name before the "|" of the header, often the outcome
    columns: str                                      # the header's column names as printed
    statistics: dict[str, float]                      # "Number of obs", "R-squared" and kin from the header
    rows: list[CoefficientRow]


@dataclass
class BatchLog:
    commands: list[EchoedCommand]
    tables: list[EstimationTable]
    ended_normally: bool                              # the last line is "end of do-file"
    error_code: int | None                            # the r(###) the run stopped with
    error_message: str                                # the lines printed before that code


def parse_batch_log(text: str) -> BatchLog:
    lines = text.splitlines()
    commands = _commands(lines)
    tables = _tables(lines, commands)
    ended, code, message = _ending(lines, commands)
    return BatchLog(commands, tables, ended, code, message)


def _commands(lines: list[str]) -> list[EchoedCommand]:
    found: list[EchoedCommand] = []
    attached = False                                  # the previous line belonged to the last command
    for index, line in enumerate(lines):
        echo = ECHO.match(line)
        if echo:
            found.append(EchoedCommand(index, echo.group(1).rstrip()))
            attached = True
            continue
        more = (CONTINUATION.match(line) or BLOCK_LINE.match(line)) if attached else None
        if more:
            found[-1].text += "\n" + more.group(1).rstrip()
        else:
            attached = False
    return found


def _tables(lines: list[str], commands: list[EchoedCommand]) -> list[EstimationTable]:
    tables: list[EstimationTable] = []
    index = previous_end = 0
    while index < len(lines):
        header_end = _table_header_end(lines, index)
        if header_end is None:
            index += 1
            continue
        top = index
        command = _command_before(commands, top)
        by_group = _by_group_before(lines, top, command)
        header = lines[header_end - 1]
        dependent, _, columns = header.partition("|")
        rows, index = _rows(lines, header_end + 1)
        region_start = max(command.line + 1 if command else 0, previous_end)   # one by-group's header, not the last one's
        statistics = _statistics(lines, region_start, top)
        tables.append(EstimationTable(top, command, by_group, dependent.strip(), columns.strip(), statistics, rows))
        previous_end = index
    return tables


def _table_header_end(lines: list[str], index: int) -> int | None:
    """If a coefficient table starts at `index` (a full rule, header lines, the column rule), the column rule's index."""
    if not FULL_RULE.match(lines[index]):
        return None
    for ahead in range(index + 1, min(index + 4, len(lines))):
        if COLUMN_RULE.match(lines[ahead]):
            header = lines[index + 1:ahead]
            return ahead if header and STANDARD_ERROR_MARK in header[-1].lower() else None
        if "|" not in lines[ahead]:
            return None
    return None


def _rows(lines: list[str], start: int) -> tuple[list[CoefficientRow], int]:
    """The rows from `start` to the table's bottom rule; returns them and the index after the rule."""
    rows: list[CoefficientRow] = []
    equation: str | None = None
    group: str | None = None
    index = start
    while index < len(lines) and not FULL_RULE.match(lines[index]):
        line = lines[index]
        index += 1
        if COLUMN_RULE.match(line) or "|" not in line:
            continue
        name_part, _, value_part = line.partition("|")
        name, values = name_part.strip(), value_part.split()
        if not name:
            group = None                               # a blank row closes a factor group
            continue
        if not values:
            if name_part.startswith(" "):
                group = name                           # a factor variable's header row, levels follow
            else:
                equation, group = name, None           # an equation's header row
            continue
        if not name_part.startswith(" ") and len(values) >= 2 and NOTE.match(" ".join(values)):
            equation, group = name, None               # "3 | (base outcome)": the equation itself is the row
            rows.append(CoefficientRow(name, None, None, note=NOTE.match(" ".join(values)).group(1)))
            continue
        if " " in name:
            continue                                   # no term has a space in its name: dprobit's "obs. P" and "pred. P" lines (2026-11-09)
        rows.append(_row(name, equation, group, values))
    return rows, index + 1


def _row(name: str, equation: str | None, group: str | None, values: list[str]) -> CoefficientRow:
    numbers = [float(v) for v in values if NUMBER.match(v)]
    note_match = NOTE.match(" ".join(v for v in values if not NUMBER.match(v)))
    coefficient = numbers[0] if numbers else None
    std_err = numbers[1] if len(numbers) > 1 else None
    return CoefficientRow(name, equation, group, coefficient, std_err, numbers, note_match.group(1) if note_match else None)


def _statistics(lines: list[str], start: int, end: int) -> dict[str, float]:
    """The `label = number` pairs printed between the command and its table, iteration logs left out."""
    found: dict[str, float] = {}
    for line in lines[start:end]:
        if line.lstrip().startswith(ITERATION_LINES) or FULL_RULE.match(line):
            continue
        segment = line.rsplit("|", 1)[-1]           # past the ANOVA columns of a regress header
        for label, number in STATISTIC.findall(segment):
            found[" ".join(label.split())] = float(number)
    return found


def _command_before(commands: list[EchoedCommand], index: int) -> EchoedCommand | None:
    before = [c for c in commands if c.line < index]
    return before[-1] if before else None


def _by_group_before(lines: list[str], index: int, command: EchoedCommand | None) -> str | None:
    start = command.line if command else 0
    groups = [BY_GROUP.match(l).group(1) for l in lines[start:index] if BY_GROUP.match(l)]
    return groups[-1] if groups else None


def _ending(lines: list[str], commands: list[EchoedCommand]) -> tuple[bool, int | None, str]:
    tail = [l for l in lines if l.strip()]
    if tail and tail[-1].strip() == END_OF_FILE:
        return True, None, ""
    code = ERROR_CODE.match(tail[-1].strip()) if tail else None
    if not code:
        return False, None, "the log does not end with \"end of do-file\" (the run was cut short)"
    start = commands[-1].line + 1 if commands else 0
    message = [l.strip() for l in lines[start:] if l.strip() and not ERROR_CODE.match(l.strip()) and l.strip() != END_OF_FILE]
    return False, int(code.group(1)), " ".join(message)
